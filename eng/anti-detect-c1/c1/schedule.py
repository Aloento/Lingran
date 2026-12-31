"""Seeded randomized block schedules and split assignment (design sections 3-4).

Session identifiers are CSPRNG tokens with no derivable candidate/workload/round
mapping. Tunnel splits are randomized within every candidate/workload/round block.
Normal rounds are whole cluster units: every capture round is assigned to exactly
one split and every session of that round shares the split, so no round leaks across
train/calibration/holdout. Anonymized group identifiers are also CSPRNG tokens.
"""
from __future__ import annotations

import random
import secrets
from collections import defaultdict
from typing import Any

from .common import (
    C1Error, CANDIDATES_PRIMARY, DEFAULT_SEED, MIN_HOLDOUT_TUNNEL_PER_CELL,
    MIN_NORMAL_HOLDOUT, MIN_NORMAL_TOTAL, NORMAL_PROFILES, TARGET_HOLDOUT_TUNNEL_PER_CELL,
    TARGET_NORMAL_TOTAL, WORKLOADS, write_json,
)

ID_SCHEME = "csprng-token-hex-16-v1"


def opaque_session_id(*_args: Any, **_kwargs: Any) -> str:
    """Return a fresh CSPRNG session ID (128 bits); ignores any old slot arguments."""
    return "sid-" + secrets.token_hex(16)


def _new_unique_sid(seen: set[str]) -> str:
    while True:
        sid = opaque_session_id()
        if sid not in seen:
            seen.add(sid)
            return sid


def _new_group_id(prefix: str) -> str:
    return prefix + secrets.token_hex(8)


def make_tunnel_schedule(
    run_id: str,
    candidates: tuple[str, ...] = CANDIDATES_PRIMARY,
    workloads: tuple[str, ...] = tuple(WORKLOADS.keys()),
    rounds: int = 15,
    per_cell_per_round: int = 8,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Build randomized candidate-order blocks; equal train/holdout per block.

    Within each (round, workload) block, each candidate gets per_cell_per_round/2
    train and holdout sessions, but which slots are train vs holdout is randomly
    shuffled per (candidate, workload, round) block with the recorded seed. Candidate
    order is independently shuffled per slot.
    """
    if per_cell_per_round < 2 or per_cell_per_round % 2 != 0:
        raise C1Error("per_cell_per_round must be an even number >= 2")
    if rounds < 1:
        raise C1Error("rounds must be >= 1")
    rng = random.Random(seed)
    seen_sids: set[str] = set()
    # One anonymous train group per (candidate, workload) cell. The custodian-only
    # bundle records the group-to-cell map; D exposes only opaque group IDs.
    group_ids = {(cand, w): _new_group_id("TG-") for cand in candidates for w in workloads}
    rows: list[dict[str, Any]] = []
    local_counts: dict[tuple[str, str, str, int], int] = defaultdict(int)
    ordinal = 0
    for r in range(rounds):
        for w in workloads:
            if w not in WORKLOADS:
                raise C1Error(f"unknown workload {w}")
            n = int(per_cell_per_round)
            # Independent random half/half split for every candidate/workload/round block.
            # Each candidate has its own split permutation so train slots differ across S2/U2.
            split_by_candidate: dict[str, list[str]] = {}
            for cand in candidates:
                slots = ["train"] * (n // 2) + ["holdout"] * (n // 2)
                rng.shuffle(slots)
                split_by_candidate[cand] = slots
            for slot in range(n):
                order = list(candidates)
                rng.shuffle(order)
                for pos, cand in enumerate(order):
                    split = split_by_candidate[cand][slot]
                    idx = local_counts[(cand, w, split, r)]
                    local_counts[(cand, w, split, r)] = idx + 1
                    sid = _new_unique_sid(seen_sids)
                    rows.append({
                        "session_id": sid, "kind": "tunnel", "candidate": cand,
                        "workload": w, "profile": None, "label": "tunnel",
                        "round": r, "block": r, "order_in_block": ordinal,
                        "order_in_slot": pos, "split": split, "local_idx": idx,
                        "dev_group": group_ids[(cand, w)],
                        "capture_seed": seed, "run_id": run_id,
                    })
                    ordinal += 1
    return {
        "run_id": run_id, "seed": seed, "candidates": list(candidates),
        "workloads": list(workloads), "rounds": rounds,
        "per_cell_per_round": per_cell_per_round, "sessions": rows,
        "counts": _tunnel_counts(rows),
        "id_scheme": ID_SCHEME,
        "split_rule": "per candidate/workload/round block, half train and half holdout; slot assignment shuffled with recorded seed; one anonymous train group per candidate/workload cell",
    }


def _tunnel_counts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: defaultdict(lambda: {"train": 0, "holdout": 0}))
    for row in rows:
        counts[row["candidate"]][row["workload"]][row["split"]] += 1
    return {c: {w: dict(v) for w, v in by_w.items()} for c, by_w in counts.items()}


def _split_round_counts(rounds: int, fracs: tuple[float, float, float]) -> dict[str, int]:
    """Allocate whole capture rounds to splits using largest remainder."""
    quotas = [rounds * f for f in fracs]
    counts = [int(q) for q in quotas]
    remaining = rounds - sum(counts)
    order = sorted(range(len(fracs)), key=lambda i: (-(quotas[i] - counts[i]), i))
    for i in order[:remaining]:
        counts[i] += 1
    return {"train": counts[0], "calibration": counts[1], "holdout": counts[2]}


def _split_session_counts(n: int, round_counts: dict[str, int], rounds: int) -> dict[str, int]:
    """Per-profile split totals proportional to allocated whole-round counts."""
    names = ("train", "calibration", "holdout")
    quotas = [n * round_counts[s] / rounds for s in names]
    counts = [int(q) for q in quotas]
    remaining = n - sum(counts)
    order = sorted(range(len(names)), key=lambda i: (-(quotas[i] - counts[i]), i))
    for i in order[:remaining]:
        counts[i] += 1
    return {s: counts[i] for i, s in enumerate(names)}


def _alloc_round_session_counts(target: int, split_rounds: list[int]) -> dict[int, int]:
    """Distribute a split's per-profile total across its whole-round clusters."""
    if not split_rounds:
        if target != 0:
            raise C1Error("positive split target with no allocated rounds")
        return {}
    q, rem = divmod(target, len(split_rounds))
    return {r: q + (1 if i < rem else 0) for i, r in enumerate(split_rounds)}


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
    """Build normal sessions with whole-round cluster splits (no round leaks).

    All sessions of a capture round (across all profiles) belong to exactly one split.
    Rounds are randomly permuted and assigned to train/calibration/holdout by record
    counts. Per profile, split totals follow the allocated round proportions exactly
    and are spread evenly over that split's round clusters.
    """
    fracs = (float(train_frac), float(calibration_frac), float(holdout_frac))
    if abs(sum(fracs) - 1.0) > 1e-9:
        raise C1Error("normal split fractions must sum to 1")
    if total < 1 or rounds < 1:
        raise C1Error("total and rounds must be >= 1")
    rng = random.Random(seed + 17)
    round_counts = _split_round_counts(rounds, fracs)
    # Chronologically blocked three-way split: all train rounds, then calibration
    # rounds, then holdout rounds. This makes ordered capture have exactly two
    # split transitions while every round block stays contiguous.
    split_rounds: dict[str, list[int]] = {}
    cursor = 0
    for split in ("train", "calibration", "holdout"):
        k = round_counts[split]
        split_rounds[split] = list(range(cursor, cursor + k))
        cursor += k
    if cursor != rounds:
        raise C1Error("split round allocation does not cover all rounds")

    per_profile = {p: total // len(profiles) + (1 if i < total % len(profiles) else 0) for i, p in enumerate(profiles)}
    seen_sids: set[str] = set()
    group_ids = {p: _new_group_id("NG-") for p in profiles}
    rows: list[dict[str, Any]] = []
    rows_by_round: dict[int, list[dict[str, Any]]] = defaultdict(list)
    local_cluster_counts: dict[tuple[str, int], int] = defaultdict(int)
    for profile in profiles:
        n = per_profile[profile]
        profile_counts = _split_session_counts(n, round_counts, rounds)
        for split in ("train", "calibration", "holdout"):
            allocated = _alloc_round_session_counts(profile_counts[split], split_rounds[split])
            for r, cnt in allocated.items():
                for _ in range(cnt):
                    sid = _new_unique_sid(seen_sids)
                    idx = local_cluster_counts[(profile, r)]
                    local_cluster_counts[(profile, r)] = idx + 1
                    rows_by_round[r].append({
                        "session_id": sid, "kind": "normal", "candidate": None,
                        "workload": None, "profile": profile, "label": "normal",
                        "round": r, "block": r, "order_in_block": 0,
                        "order_in_slot": 0, "split": split, "local_idx": idx,
                        "dev_group": group_ids[profile],
                        "capture_seed": seed, "run_id": run_id,
                    })
    # Preserve capture-time round/day contiguity in the executable schedule. Shuffle
    # only within each round block, then emit whole rounds in chronological order.
    for r in range(rounds):
        bucket = rows_by_round.get(r, [])
        rng.shuffle(bucket)
        rows.extend(bucket)
    if len(rows) != total:
        raise C1Error(f"normal schedule row count {len(rows)} != total {total}")
    for i, row in enumerate(rows):
        row["order_in_block"] = i
    counts: dict[str, dict[str, int]] = {p: {"train": 0, "calibration": 0, "holdout": 0} for p in profiles}
    for row in rows:
        counts[row["profile"]][row["split"]] += 1
    return {
        "run_id": run_id, "seed": seed + 17, "profiles": list(profiles),
        "total": total, "rounds": rounds, "sessions": rows, "counts": counts,
        "split_rounds": split_rounds, "round_counts": round_counts,
        "id_scheme": ID_SCHEME,
        "split_rule": "chronologically blocked whole-round clusters: train rounds then calibration rounds then holdout rounds; every session in a round (and profile/round cluster) shares that split; round blocks are contiguous in execution order with within-round shuffling only",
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
