"""Deterministic randomized block schedules and split assignment (design sections 3-4)."""
from __future__ import annotations

import random
from collections import defaultdict
from typing import Any

from .common import (
    C1Error, CANDIDATES_PRIMARY, DEFAULT_SEED, MIN_HOLDOUT_TUNNEL_PER_CELL,
    MIN_NORMAL_HOLDOUT, MIN_NORMAL_TOTAL, NORMAL_PROFILES, TARGET_HOLDOUT_TUNNEL_PER_CELL,
    TARGET_NORMAL_TOTAL, WORKLOADS, sha256_text, write_json,
)


def opaque_session_id(run_id: str, kind: str, candidate: str, group: str, round_idx: int, idx: int) -> str:
    """Opaque ID hides label/candidate/workload from blind packages and filenames."""
    return "sid-" + sha256_text(f"{run_id}|{kind}|{candidate}|{group}|{round_idx}|{idx}")[:20]


def make_tunnel_schedule(
    run_id: str,
    candidates: tuple[str, ...] = CANDIDATES_PRIMARY,
    workloads: tuple[str, ...] = tuple(WORKLOADS.keys()),
    rounds: int = 15,
    per_cell_per_round: int = 8,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Build randomized candidate-order blocks; each cell gets equal train/holdout per round."""
    if per_cell_per_round < 2 or per_cell_per_round % 2 != 0:
        raise C1Error("per_cell_per_round must be an even number >= 2")
    if rounds < 1:
        raise C1Error("rounds must be >= 1")
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    ordinal = 0
    for r in range(rounds):
        for w in workloads:
            if w not in WORKLOADS:
                raise C1Error(f"unknown workload {w}")
            for slot in range(per_cell_per_round):
                split = "train" if slot < per_cell_per_round // 2 else "holdout"
                order = list(candidates)
                rng.shuffle(order)
                for pos, cand in enumerate(order):
                    idx = sum(1 for x in rows if x["candidate"] == cand and x["workload"] == w and x["split"] == split and x["round"] == r)
                    sid = opaque_session_id(run_id, "tunnel", cand, w, r, slot * 10 + pos)
                    rows.append({
                        "session_id": sid, "kind": "tunnel", "candidate": cand,
                        "workload": w, "profile": None, "label": "tunnel",
                        "round": r, "block": r, "order_in_block": ordinal,
                        "order_in_slot": pos, "split": split, "local_idx": idx,
                        "dev_group": "TG-" + sha256_text(run_id + "|" + w)[:8],
                        "capture_seed": seed, "run_id": run_id,
                    })
                    ordinal += 1
    return {
        "run_id": run_id, "seed": seed, "candidates": list(candidates),
        "workloads": list(workloads), "rounds": rounds,
        "per_cell_per_round": per_cell_per_round, "sessions": rows,
        "counts": _tunnel_counts(rows),
    }


def _tunnel_counts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: defaultdict(lambda: {"train": 0, "holdout": 0}))
    for row in rows:
        counts[row["candidate"]][row["workload"]][row["split"]] += 1
    return {c: {w: dict(v) for w, v in by_w.items()} for c, by_w in counts.items()}


def make_normal_schedule(
    run_id: str,
    total: int = TARGET_NORMAL_TOTAL,
    train_frac: float = 0.60,
    calibration_frac: float = 0.20,
    holdout_frac: float = 0.20,
    profiles: tuple[str, ...] = NORMAL_PROFILES,
    rounds: int = 15,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    if abs(train_frac + calibration_frac + holdout_frac - 1.0) > 1e-9:
        raise C1Error("normal split fractions must sum to 1")
    if total < 1 or rounds < 1:
        raise C1Error("total and rounds must be >= 1")
    rng = random.Random(seed + 17)
    rows: list[dict[str, Any]] = []
    per_profile = {p: total // len(profiles) + (1 if i < total % len(profiles) else 0) for i, p in enumerate(profiles)}
    for p_idx, profile in enumerate(profiles):
        n = per_profile[profile]
        n_train = int(round(n * train_frac))
        n_cal = int(round(n * calibration_frac))
        n_hold = n - n_train - n_cal
        if min(n_train, n_cal, n_hold) < 0:
            raise C1Error("normal split allocation negative")
        splits = ["train"] * n_train + ["calibration"] * n_cal + ["holdout"] * n_hold
        rng.shuffle(splits)
        for i in range(n):
            r = i % rounds
            sid = opaque_session_id(run_id, "normal", "normal", profile, r, i)
            rows.append({
                "session_id": sid, "kind": "normal", "candidate": None,
                "workload": None, "profile": profile, "label": "normal",
                "round": r, "block": r, "order_in_block": i,
                "order_in_slot": i % len(profiles), "split": splits[i],
                "local_idx": i, "dev_group": "NG-" + sha256_text(run_id + "|" + profile)[:8],
                "capture_seed": seed, "run_id": run_id,
            })
    rng.shuffle(rows)
    for i, row in enumerate(rows):
        row["order_in_block"] = i
    counts: dict[str, dict[str, int]] = {p: {"train": 0, "calibration": 0, "holdout": 0} for p in profiles}
    for row in rows:
        counts[row["profile"]][row["split"]] += 1
    return {
        "run_id": run_id, "seed": seed + 17, "profiles": list(profiles),
        "total": total, "rounds": rounds, "sessions": rows, "counts": counts,
    }


def schedule_minima_failures(tunnel_sessions: list[dict[str, Any]], normal_sessions: list[dict[str, Any]], target: bool = False) -> list[str]:
    """Return reasons the corpus is below frozen C1 minima/targets (empty = meets target)."""
    failures: list[str] = []
    cell: dict[tuple[str, str, str], int] = defaultdict(int)
    for row in tunnel_sessions:
        if row.get("kind") == "tunnel":
            cell[(row["candidate"], row["workload"], row["split"])] += 1
    for cand in ("S2", "U2"):
        for w in WORKLOADS:
            hold = cell.get((cand, w, "holdout"), 0)
            train = cell.get((cand, w, "train"), 0)
            need = TARGET_HOLDOUT_TUNNEL_PER_CELL if target else MIN_HOLDOUT_TUNNEL_PER_CELL
            if hold < need:
                failures.append(f"cell {cand}/{w} holdout={hold} < {need}")
            if target and train < TARGET_HOLDOUT_TUNNEL_PER_CELL:
                failures.append(f"cell {cand}/{w} train={train} < {TARGET_HOLDOUT_TUNNEL_PER_CELL}")
            if not target and train < MIN_HOLDOUT_TUNNEL_PER_CELL:
                failures.append(f"cell {cand}/{w} train={train} < {MIN_HOLDOUT_TUNNEL_PER_CELL}")
    normal_total = len(normal_sessions)
    normal_hold = sum(1 for x in normal_sessions if x.get("split") == "holdout")
    if normal_total < (TARGET_NORMAL_TOTAL if target else MIN_NORMAL_TOTAL):
        failures.append(f"normal total={normal_total} < {TARGET_NORMAL_TOTAL if target else MIN_NORMAL_TOTAL}")
    if normal_hold < (10000 if target else MIN_NORMAL_HOLDOUT):
        failures.append(f"normal holdout={normal_hold} < {10000 if target else MIN_NORMAL_HOLDOUT}")
    return failures


def write_schedule(path: Any, schedule: dict[str, Any]) -> None:
    write_json(path, schedule)

