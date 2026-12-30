"""NON-GATE synthetic mechanics dry-run and resource estimator for C1.

Synthetic traces are arbitrary fixtures used only to exercise the full pipeline:
raw shape -> features -> schedule -> D/B custody packages -> classifier/training ->
calibration -> sealed score -> cluster bootstrap -> report. They are not real
network captures, not a pilot on S2/U2/U3, and NEVER enter a C1 gate calculation.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

from . import __version__
from .common import (
    C1Error, DEFAULT_SEED, GATE_STATUS_NONGATE, NORMAL_PROFILES, RAW_SHAPE_KEYS,
    WORKLOADS, canonical_json, feature_window_us_for_workload, read_json, sha256_text, utc_now, write_json, write_jsonl,
)
from .custody import build_packages
from .features import FEATURE_NAMES, FEATURE_NAMES_SHA256, FEATURE_VERSION, extract_feature_dict, validate_feature_row
from .model import evaluate_model, train_primary
from .schedule import make_normal_schedule, make_tunnel_schedule


def _event(sid: str, t_us: int, direction: str, wire_len: int, udp: bool) -> dict[str, Any]:
    wire_len = max(1, int(wire_len))
    row = {
        "session_id": sid, "direction": direction,
        "relative_time_us": max(0, int(t_us)),
        "packet_wire_length": wire_len,
        "ip_payload_length": max(0, wire_len - 40),
        "udp_datagram_boundary": bool(udp),
    }
    if set(row) != set(RAW_SHAPE_KEYS):
        raise C1Error("internal raw shape schema error")
    return row


def _gen_normal(profile: str, rng: random.Random, sid: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    def add(t_ms: float, direction: str, wire: int, udp: bool = False) -> None:
        out.append(_event(sid, int(t_ms * 1000), direction, wire, udp))
    if profile == "web":
        t = rng.uniform(5, 150)
        while t < 29_000:
            add(t, "c2s", rng.randint(60, 180))
            for j in range(rng.randint(1, 6)):
                t += rng.uniform(1, 8)
                add(t, "s2c", rng.choice([300, 600, 1200, 1452, 2900, 5800]) + rng.randint(-20, 20))
            t += rng.uniform(40, 700)
    elif profile == "streaming":
        t = 0.0
        while t < 29_500:
            add(t, "s2c", rng.randint(1180, 1450))
            if rng.random() < 0.15:
                add(t + 0.5, "c2s", rng.randint(50, 100))
            t += rng.uniform(40, 180)
    elif profile == "bulk":
        t = 0.0
        while t < 29_800:
            add(t, "c2s", rng.randint(1350, 1490))
            for _ in range(rng.randint(1, 4)):
                t += rng.uniform(0.2, 2.0)
                add(t, "s2c", rng.randint(54, 120))
            t += rng.uniform(1, 5)
    elif profile == "conferencing":
        t = 0.0
        while t < 29_500:
            add(t, "c2s", rng.randint(200, 1200), True)
            add(t + rng.uniform(5, 25), "s2c", rng.randint(200, 1200), True)
            t += rng.uniform(20, 60)
    elif profile == "api":
        t = rng.uniform(5, 80)
        while t < 29_000:
            add(t, "c2s", rng.randint(80, 220))
            add(t + rng.uniform(0.5, 3.0), "s2c", rng.randint(220, 1100))
            t += rng.uniform(15, 90)
    else:
        raise C1Error(profile)
    return out


def _gen_quic_look(workload: str, rng: random.Random, sid: str) -> list[dict[str, Any]]:
    """Synthetic QUIC-look-like fixture (1250/1452-byte UDP-shaped packets)."""
    out: list[dict[str, Any]] = []
    def add(t_ms: float, direction: str, wire: int | None = None) -> None:
        if wire is None:
            wire = rng.choice([1250, 1250, 1250, 1452, 1452, 1200, 1280])
        out.append(_event(sid, int(t_ms * 1000), direction, wire, True))
    t = 0.0
    for i in range(6):
        add(t, "c2s" if i % 2 == 0 else "s2c", rng.choice([1250, 1250, 1200]))
        t += rng.uniform(0.2, 3.0)
    if workload == "W1":
        while t < 29_000:
            t += rng.uniform(2500, 5500)
            add(t, "c2s"); add(t + rng.uniform(1, 10), "s2c")
    elif workload == "W2":
        for _ in range(100):
            if t > 29_000:
                break
            add(t, "c2s"); add(t + rng.uniform(0.5, 3), "s2c")
            t += rng.uniform(20, 120)
    elif workload in ("W3", "W5"):
        while t < 28_500:
            add(t, "c2s", 1250 if rng.random() < 0.2 else 1452)
            for _ in range(rng.randint(2, 6)):
                t += rng.uniform(0.3, 2.0); add(t, "s2c", rng.randint(1200, 1452))
            t += rng.uniform(1.0, 5.0)
    elif workload == "W4":
        while t < 29_500:
            add(t, "c2s", 1250 if rng.random() < 0.25 else 1452)
            t += rng.uniform(0.5, 3.5); add(t, "s2c", rng.randint(1220, 1452))
            t += rng.uniform(4.0, 10.0)
    else:
        while t < 8_000:
            add(t, "s2c", rng.randint(1200, 1452)); t += rng.uniform(8, 30)
            if rng.random() < 0.2:
                add(t, "c2s", 80)
        t = 26000.0 if rng.random() < 0.5 else 28500.0
        while t < 29_500:
            add(t, "s2c", rng.randint(1200, 1452)); t += rng.uniform(8, 30)
    return out


def _gen_mimic_normal(workload: str, rng: random.Random, sid: str) -> list[dict[str, Any]]:
    mapping = {"W1": "web", "W2": "api", "W3": "bulk", "W4": "bulk", "W5": "streaming", "W6": "streaming"}
    return _gen_normal(mapping[workload], rng, sid)


def generate_synthetic_shapes(
    sid: str, kind: str, workload: str | None, profile: str | None, candidate: str | None,
    scenario: str, seed: int,
) -> list[dict[str, Any]]:
    """Deterministic arbitrary fixture; NOT real S2/U2/normal network traffic."""
    h = sha256_text(f"{scenario}|{sid}|{seed}")
    rng = random.Random(int(h[:16], 16))
    if kind == "normal":
        if profile not in NORMAL_PROFILES:
            raise C1Error("bad normal profile")
        return _gen_normal(profile, rng, sid)
    if workload not in WORKLOADS:
        raise C1Error("bad workload")
    if candidate == "U2":
        return _gen_quic_look(workload, rng, sid)
    if candidate == "S2":
        if scenario == "positive_control":
            return _gen_mimic_normal(workload, rng, sid)
        if scenario == "null_control":
            return _gen_quic_look(workload, rng, sid)
        raise C1Error(f"unknown synthetic scenario {scenario}")
    return _gen_quic_look(workload, rng, sid)


def mechanics_dryrun(
    out_dir: Path | str,
    scenario: str = "positive_control",
    rounds: int = 6,
    per_cell_per_round: int = 2,
    normal_total: int = 400,
    normal_rounds: int | None = None,
    replicates: int = 200,
    seed: int = DEFAULT_SEED,
    search_evals: int = 4,
    raw_sample_per_kind: int = 3,
    tag: str = "pilot-nongate",
) -> dict[str, Any]:
    """Run fully synthetic NON-GATE mechanics check; returns summary manifest."""
    if scenario not in ("positive_control", "null_control"):
        raise C1Error("scenario must be positive_control or null_control")
    out = Path(out_dir)
    if out.exists() and any(out.iterdir()):
        raise C1Error(f"refusing to overwrite non-empty dry-run directory {out}")
    out.mkdir(parents=True, exist_ok=True)
    t_all = time.perf_counter()
    meta: dict[str, Any] = {
        "run_kind": f"{tag}-mechanics-dryrun", "gate_status": GATE_STATUS_NONGATE,
        "PILOT": "NON-GATE", "synthetic_only": True,
        "scenario": scenario, "created_at_utc": utc_now(),
        "code_version": __version__, "seed": seed,
        "python": sys.version, "platform": platform.platform(),
        "numpy": np.__version__,
        "design_sha256": "38388c0be0ba00210233297a4c73012f3d6d72f02164156c7d0cfaa93fc3933a",
        "warning": "Synthetic fixtures only. This run verifies mechanics, not real S2/U2 performance and NEVER enters a C1 gate calculation.",
    }
    write_json(out / "RUN-META.json", meta)
    t = time.perf_counter()
    tunnel_sched = make_tunnel_schedule(f"{tag}-{scenario}", candidates=("S2", "U2"), rounds=rounds, per_cell_per_round=per_cell_per_round, seed=seed)
    normal_sched = make_normal_schedule(f"{tag}-{scenario}", total=normal_total, rounds=normal_rounds or rounds, seed=seed)
    write_json(out / "schedules/tunnel-schedule.json", tunnel_sched)
    write_json(out / "schedules/normal-schedule.json", normal_sched)
    gen_duration = time.perf_counter() - t

    features_by_sid: dict[str, dict[str, Any]] = {}
    raw_samples: dict[str, list[dict[str, Any]]] = {}
    raw_bytes_sample = 0
    raw_events_sample = 0
    t = time.perf_counter()
    for group_kind, sched in (("tunnel", tunnel_sched), ("normal", normal_sched)):
        kept = 0
        for row in sched["sessions"]:
            sid = row["session_id"]
            rows = generate_synthetic_shapes(sid, row["kind"], row.get("workload"), row.get("profile"), row.get("candidate"), scenario, seed)
            window_us = feature_window_us_for_workload(row["workload"]) if row["kind"] == "tunnel" else 30_000_000
            fdict = extract_feature_dict(rows, window_us=window_us)
            frow = {"session_id": sid, "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": [fdict[n] for n in FEATURE_NAMES]}
            validate_feature_row(frow)
            features_by_sid[sid] = frow
            if kept < raw_sample_per_kind:
                raw_samples[sid] = rows
                raw_bytes_sample += sum(len(canonical_json(r)) + 1 for r in rows)
                raw_events_sample += len(rows)
                kept += 1
    extract_duration = time.perf_counter() - t
    raw_dir = out / "raw-shape-sample"
    for sid, rows in raw_samples.items():
        write_jsonl(raw_dir / f"{sid}.jsonl", rows)

    t = time.perf_counter()
    pkg_manifest = build_packages(out / "packages", tunnel_sched, normal_sched, features_by_sid, gate_status=GATE_STATUS_NONGATE)
    package_duration = time.perf_counter() - t
    labels_obj = read_json(out / "packages/custodian-only/holdout-labels.sealed.json")
    if labels_obj.get("encrypted"):
        raise C1Error("unexpected encrypted synthetic labels without key")
    holdout_labels = json.loads(labels_obj["data"])["labels"]

    t = time.perf_counter()
    try:
        model_meta = train_primary(out / "packages/development-D/features.jsonl", out / "model", search_evals=search_evals, seed=seed, allow_fallback=True, n_folds=3, n_jobs=1)
    except Exception as e:
        write_json(out / "FAILURE.json", {"gate_status": GATE_STATUS_NONGATE, "error": str(e), "type": type(e).__name__})
        raise
    train_duration = time.perf_counter() - t

    t = time.perf_counter()
    metrics = evaluate_model(out / "model", out / "packages/development-D/features.jsonl", out / "packages/blind-B/features.jsonl", holdout_labels, out / "evaluation", replicates=replicates, seed=seed, enforce_minima=False, gate_requested=False)
    eval_duration = time.perf_counter() - t

    all_events = sum(len(v) for v in raw_samples.values())
    feature_file_bytes = (out / "packages/blind-B/features.jsonl").stat().st_size + (out / "packages/development-D/features.jsonl").stat().st_size
    total_sessions = len(features_by_sid)
    feature_bytes_per_session = feature_file_bytes / max(1, total_sessions)
    raw_bytes_per_session = raw_bytes_sample / max(1, raw_sample_per_kind * 2)
    target_tunnel_sessions = 1440
    target_normal_sessions = 50000
    est_feature_gb = (target_tunnel_sessions + target_normal_sessions) * feature_bytes_per_session / (1024 ** 3)
    est_raw_shape_gb = (target_tunnel_sessions + target_normal_sessions) * raw_bytes_per_session / (1024 ** 3)
    summary: dict[str, Any] = {
        "run_kind": f"{tag}-mechanics-dryrun", "gate_status": GATE_STATUS_NONGATE,
        "PILOT": "NON-GATE", "synthetic_only": True, "scenario": scenario,
        "created_at_utc": utc_now(), "run_meta": meta,
        "config": {"rounds": rounds, "per_cell_per_round": per_cell_per_round, "normal_total": normal_total, "normal_rounds": normal_rounds or rounds, "replicates": replicates, "seed": seed, "search_evals": search_evals},
        "counts": {"tunnel_sessions": len(tunnel_sched["sessions"]), "normal_sessions": len(normal_sched["sessions"]), "total_sessions": total_sessions, "raw_sample_sessions": len(raw_samples), "raw_sample_events": all_events},
        "model": {"gate_eligible": model_meta["gate_eligible"], "model_type": model_meta["model_type"], "best_cv_logloss": model_meta["best_cv_logloss"], "hyperparameters": model_meta["hyperparameters"], "thresholds": model_meta["thresholds"], "search_evals": model_meta["search_evals"], "note": model_meta["note"]},
        "packages": {"manifest_digest": pkg_manifest["manifest_digest"], "counts": pkg_manifest["counts"], "label_strip_ok": pkg_manifest["label_strip_check"]["ok"], "custodian_bundle_encrypted": pkg_manifest["custodian_bundle_encrypted"]},
        "evaluation": metrics,
        "timings_s": {"schedule_generate": gen_duration, "synthetic_generate_extract": extract_duration, "packaging": package_duration, "train_cv_fallback": train_duration, "evaluate_bootstrap": eval_duration, "total": time.perf_counter() - t_all},
        "resource_estimates_synthetic_only": {
            "feature_jsonl_bytes_per_session": feature_bytes_per_session,
            "raw_shape_jsonl_bytes_per_session_mean": raw_bytes_per_session,
            "full_c1_extract_feature_jsonl_gb": est_feature_gb,
            "full_c1_raw_shape_jsonl_gb_if_retained_all": est_raw_shape_gb,
            "note": "Storage extrapolation from synthetic JSONL sizes; real packet counts depend on path/candidate workloads. Bootstrap timing scales with calibration/holdout counts and replicates; current tiny run is not a full-C1 timing benchmark.",
        },
        "non_gate_assertions": {"synthetic_only": True, "no_real_network_capture": True, "no_gate_claim": True, "gate_status_every_artifact": GATE_STATUS_NONGATE},
    }
    if not pkg_manifest["label_strip_check"]["ok"]:
        raise C1Error("package label strip check failed")
    if metrics.get("gate_status") != GATE_STATUS_NONGATE:
        raise C1Error("non-gate run produced gate-like status")
    write_json(out / "SUMMARY.json", summary)
    m = summary["model"]
    report_lines = [
        f"# C1 {tag} mechanics dry-run - {scenario} (GATE_STATUS: NOT_A_GATE)", "",
        "**PILOT-NONGATE / synthetically generated only.** This report validates code mechanics and estimates scale; it is NOT a measurement of S2, U2, U1, normal traffic, or C1 gate performance and must never enter a C1 gate calculation.", "",
        f"- Run kind: {summary['run_kind']}; created {summary['created_at_utc']}",
        f"- Scenario: {scenario} (synthetic fixture: positives/controls are arbitrary, not real traffic)",
        f"- Counts: {summary['counts']}",
        f"- Model: {m['model_type']} gate_eligible={m['gate_eligible']}; {m['note']}",
        f"- Package label-strip ok: {summary['packages']['label_strip_ok']}; custodian encrypted: {summary['packages']['custodian_bundle_encrypted']} (non-gate prep only)",
        "", "## Synthetic exploratory statistics (NOT GATE)", "",
        f"- Normal holdout n: {metrics['counts']['normal_holdout']}; tunnel holdout n: {metrics['counts']['tunnel_holdout']}",
        f"- Thresholds: {metrics['thresholds']}",
    ]
    for ak in ("0.001", "0.010"):
        ds = metrics["delta_U2_minus_S2"][ak]
        report_lines.append(f"- alpha={ak}: TPR S2={metrics['pooled_tpr_equal_workload_weight']['S2'][ak]:.3f}, U2={metrics['pooled_tpr_equal_workload_weight']['U2'][ak]:.3f}, point delta={ds.get('point')}, one-sided 95% lower={ds.get('one_sided_95_lower')}")
    report_lines += [
        "- Realized normal holdout FPR: " + ", ".join(f"{ak}: {metrics['normal_holdout_fpr'][ak]['rate']:.4f}" for ak in ("0.001", "0.010")),
        f"- Criterion lower>0 both alpha: {metrics['criterion_lower_gt_zero_both_alphas']} (synthetic mechanics only; not a gate result)",
        "", "## Timings and synthetic resource estimate (NON-GATE)", "",
        f"- Timings (s): {json.dumps(summary['timings_s'])}",
        f"- Feature JSONL bytes/session (synthetic): {feature_bytes_per_session:.1f}; raw-shape bytes/session sample mean: {raw_bytes_per_session:.1f}",
        f"- Extrapolated full-C1 features ~{est_feature_gb:.3f} GB, raw-shape JSONL if all retained ~{est_raw_shape_gb:.3f} GB (synthetic only; real gate sizes must be measured on routed-path capture)",
        "", "## Artifacts", "- SUMMARY.json, RUN-META.json, schedules/, packages/, model/, evaluation/, raw-shape-sample/",
        "- No real payload, addresses, ports, certificates, or credentials are stored.", "",
    ]
    (out / "REPORT.md").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C1 NON-GATE synthetic mechanics dry-run")
    ap.add_argument("--out", required=True)
    ap.add_argument("--scenario", choices=["positive_control", "null_control"], default="positive_control")
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--per-cell-per-round", type=int, default=2)
    ap.add_argument("--normal-total", type=int, default=400)
    ap.add_argument("--normal-rounds", type=int, default=None)
    ap.add_argument("--replicates", type=int, default=200)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--search-evals", type=int, default=4)
    ap.add_argument("--tag", default="pilot-nongate")
    args = ap.parse_args(argv)
    try:
        s = mechanics_dryrun(args.out, scenario=args.scenario, rounds=args.rounds, per_cell_per_round=args.per_cell_per_round, normal_total=args.normal_total, normal_rounds=args.normal_rounds, replicates=args.replicates, seed=args.seed, search_evals=args.search_evals, tag=args.tag)
    except C1Error as e:
        print(f"C1_ERROR: {e}", file=sys.stderr)
        return 2
    print(json.dumps({"gate_status": s["gate_status"], "scenario": s["scenario"], "counts": s["counts"], "model_type": s["model"]["model_type"], "criterion_lower_gt_zero_both_alphas": s["evaluation"]["criterion_lower_gt_zero_both_alphas"], "delta": {ak: {"point": s["evaluation"]["delta_U2_minus_S2"][ak]["point"], "lower": s["evaluation"]["delta_U2_minus_S2"][ak]["one_sided_95_lower"]} for ak in ("0.001", "0.010")}, "timings_s": s["timings_s"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
