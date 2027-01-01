"""Primary GBDT training, threshold calibration, holdout scoring and cluster bootstrap."""
from __future__ import annotations

import itertools
import json
import math
import pickle
import random
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

import numpy as np
from scipy.stats import beta as beta_dist

from .common import (
    C1Error, DEFAULT_BOOTSTRAP_REPLICATES, DEFAULT_SEED, EVALUATION_PROFILE_CI_SMALL,
    EVALUATION_PROFILE_LOW_SPEC, EVALUATION_PROFILE_STANDARD, FEATURE_VERSION,
    WORKLOADS, normalize_evaluation_profile, profile_alpha_grid, profile_minima,
    read_json, read_jsonl, sha256_file, sha256_text, utc_now, write_json, write_jsonl,
)
from .features import FEATURE_NAMES, FEATURE_NAMES_SHA256, validate_feature_row

PRIMARY_SEARCH_SPACE: dict[str, list[Any]] = {
    "num_leaves": [15, 31, 63],
    "learning_rate": [0.03, 0.05, 0.1],
    "min_data_in_leaf": [20, 50, 100],
    "feature_fraction": [0.6, 0.8, 1.0],
    "bagging_fraction": [0.7, 0.9, 1.0],
    "lambda_l2": [0.0, 1.0, 5.0],
    "n_estimators": [100, 200, 300],
}
PRIMARY_SEARCH_EVALS = 24
PRIMARY_CV_FOLDS = 5
PRIMARY_SELECTION_METRIC = "mean grouped-CV binary_logloss (lower is better); tie-break lexicographic hyperparameters"


def alpha_key(alpha: float) -> str:
    return f"{float(alpha):.3f}"


def alpha_keys_for_profile(profile: str = EVALUATION_PROFILE_STANDARD) -> tuple[str, ...]:
    """Stable threshold keys for the profile alpha grid (standard: 0.001/0.010, ci-small: 0.050/0.100)."""
    return tuple(alpha_key(a) for a in profile_alpha_grid(profile))


def _model_profile_note(profile: str) -> str | None:
    if profile == EVALUATION_PROFILE_CI_SMALL:
        return ("CI-small reduced statistical profile (3,000 normal / 360 tunnel, calibration FPR points 5% and 10%, "
                "reduced power). Explicitly NOT original C1 and NOT the low-spec original-corpus profile; no C1 gate or superiority claim.")
    if profile == EVALUATION_PROFILE_LOW_SPEC:
        return "Reduced-resource low-spec host profile with the original C1 corpus and statistical thresholds."
    return None


def load_dev_rows(path: Path | str) -> list[dict[str, Any]]:
    rows = read_jsonl(path)
    allowed = {"session_id", "label", "split", "group_id", "round", "extractor_version", "feature_names_sha256", "features"}
    for row in rows:
        if set(row.keys()) != allowed:
            raise C1Error(f"dev row keys invalid: {sorted(row.keys())}")
        if row["label"] not in ("normal", "tunnel"):
            raise C1Error("dev row has invalid label")
        if row["split"] not in ("train", "calibration"):
            raise C1Error("dev row has invalid split")
        if not isinstance(row["round"], int):
            raise C1Error("dev row requires integer round")
        frow = {k: row[k] for k in ("session_id", "extractor_version", "feature_names_sha256", "features")}
        validate_feature_row(frow)
    return rows


def _matrix(rows: list[dict[str, Any]]) -> np.ndarray:
    return np.asarray([r["features"] for r in rows], dtype=np.float64)


def grouped_folds(rounds: list[int], k: int = PRIMARY_CV_FOLDS) -> list[np.ndarray]:
    uniq = sorted(set(int(r) for r in rounds))
    if len(uniq) < 2:
        raise C1Error("grouped CV requires at least 2 distinct capture rounds")
    k = max(2, min(int(k), len(uniq)))
    fold_of_round = {r: i % k for i, r in enumerate(uniq)}
    folds = [np.array([i for i, r in enumerate(rounds) if fold_of_round[int(r)] == f], dtype=np.int64) for f in range(k)]
    return [f for f in folds if f.size > 0]


def search_candidates(max_evals: int, seed: int = DEFAULT_SEED) -> list[dict[str, Any]]:
    keys = sorted(PRIMARY_SEARCH_SPACE)
    combos = [dict(zip(keys, vals)) for vals in itertools.product(*(PRIMARY_SEARCH_SPACE[k] for k in keys))]
    rng = random.Random(seed)
    rng.shuffle(combos)
    if max_evals < 1 or max_evals > len(combos):
        raise C1Error(f"search_evals must be between 1 and {len(combos)}")
    return combos[:max_evals]


def _params_key(params: dict[str, Any]) -> str:
    return json.dumps(params, sort_keys=True, separators=(",", ":"))


def _logloss(y: np.ndarray, p: np.ndarray) -> float:
    p = np.clip(p.astype(np.float64), 1e-15, 1.0 - 1e-15)
    return float(-np.mean(y * np.log(p) + (1.0 - y) * np.log(1.0 - p)))


def _fit_lightgbm(X: np.ndarray, y: np.ndarray, params: dict[str, Any], seed: int, n_jobs: int = 1):
    try:
        import lightgbm as lgb  # type: ignore
    except Exception as e:
        raise C1Error("LightGBM is required for the primary C1 classifier (non-gate mechanics may pass --allow-non-gate-fallback)") from e
    p = {
        "objective": "binary", "verbosity": -1, "random_state": int(seed),
        "deterministic": True, "force_row_wise": True, "num_threads": int(n_jobs),
        "bagging_freq": 1, "bagging_fraction": float(params["bagging_fraction"]),
        "feature_fraction": float(params["feature_fraction"]),
        "lambda_l2": float(params["lambda_l2"]),
        "min_child_samples": int(params["min_data_in_leaf"]),
        "num_leaves": int(params["num_leaves"]),
        "learning_rate": float(params["learning_rate"]),
        "n_estimators": int(params["n_estimators"]),
    }
    model = lgb.LGBMClassifier(**p)
    model.fit(X, y)
    return model


def _fit_fallback(X: np.ndarray, y: np.ndarray, params: dict[str, Any], seed: int):
    try:
        from sklearn.ensemble import HistGradientBoostingClassifier  # type: ignore
    except Exception as e:
        raise C1Error("scikit-learn fallback unavailable; install LightGBM for primary classifier") from e
    model = HistGradientBoostingClassifier(
        max_iter=int(params["n_estimators"]), learning_rate=float(params["learning_rate"]),
        max_leaf_nodes=int(params["num_leaves"]), min_samples_leaf=int(params["min_data_in_leaf"]),
        l2_regularization=float(params["lambda_l2"]), max_features=float(params["feature_fraction"]),
        early_stopping=False, random_state=int(seed),
    )
    model.fit(X, y)
    return model


def _predict_model(model: Any, model_type: str, X: np.ndarray) -> np.ndarray:
    if model_type == "lightgbm":
        return np.asarray(model.predict_proba(X)[:, 1], dtype=np.float64)
    return np.asarray(model.predict_proba(X)[:, 1], dtype=np.float64)


def calibrate_threshold(neg_scores: np.ndarray | list[float], alpha: float) -> float:
    """Largest observed calibration-negative score threshold with empirical FPR <= alpha."""
    arr = np.asarray(neg_scores, dtype=np.float64)
    if arr.size == 0:
        raise C1Error("cannot calibrate threshold with zero calibration negatives")
    allowed = int(math.floor(alpha * arr.size + 1e-12))
    if allowed <= 0:
        return float(np.nextafter(np.max(arr), np.inf))
    vals = np.unique(arr)[::-1]
    for v in vals:
        if int(np.sum(arr >= v)) <= allowed:
            return float(v)
    return float(np.nextafter(np.max(arr), np.inf))


def gate_eligibility_failures(model_type: str, search_evals: int, n_folds_requested: int, n_folds_effective: int) -> list[str]:
    """Frozen primary-model eligibility checks (fail closed on any deviation)."""
    failures: list[str] = []
    if model_type != "lightgbm":
        failures.append(f"model_type={model_type!r} is not primary lightgbm")
    if int(search_evals) != PRIMARY_SEARCH_EVALS:
        failures.append(f"search_evals={search_evals} != frozen {PRIMARY_SEARCH_EVALS}")
    if int(n_folds_requested) != PRIMARY_CV_FOLDS:
        failures.append(f"n_folds_requested={n_folds_requested} != frozen {PRIMARY_CV_FOLDS}")
    if int(n_folds_effective) != PRIMARY_CV_FOLDS:
        failures.append(f"cv_folds_effective={n_folds_effective} != frozen {PRIMARY_CV_FOLDS} (need >=5 distinct training rounds)")
    return failures


def train_primary(
    dev_features_path: Path | str,
    out_dir: Path | str,
    search_evals: int = PRIMARY_SEARCH_EVALS,
    seed: int = DEFAULT_SEED,
    allow_fallback: bool = False,
    n_folds: int = PRIMARY_CV_FOLDS,
    n_jobs: int = 1,
    evaluation_profile: str = EVALUATION_PROFILE_STANDARD,
) -> dict[str, Any]:
    """Train binary tunnel-vs-normal GBDT on train split only, calibrate on calibration split."""
    profile = normalize_evaluation_profile(evaluation_profile)
    alphas = profile_alpha_grid(profile)
    rows = load_dev_rows(dev_features_path)
    train_rows = [r for r in rows if r["split"] == "train"]
    cal_rows = [r for r in rows if r["split"] == "calibration"]
    if not train_rows or not cal_rows:
        raise C1Error("dev package must contain train and calibration splits")
    if any(r["label"] != "normal" for r in cal_rows):
        raise C1Error("calibration split must contain only normal negatives")
    if any(r["label"] != "normal" and r["split"] != "train" for r in rows):
        raise C1Error("tunnel rows are only allowed in train split")
    # Equalize tunnel workload groups inside train by deterministic subsampling to min count.
    rng = random.Random(seed)
    tunnel_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    normal_train: list[dict[str, Any]] = []
    for r in train_rows:
        if r["label"] == "tunnel":
            tunnel_groups[r["group_id"]].append(r)
        else:
            normal_train.append(r)
    if not tunnel_groups or not normal_train:
        raise C1Error("training split needs both normal and tunnel rows")
    min_count = min(len(v) for v in tunnel_groups.values())
    balanced_tunnel: list[dict[str, Any]] = []
    for g in sorted(tunnel_groups):
        grp = sorted(tunnel_groups[g], key=lambda x: x["session_id"])
        rng.shuffle(grp)
        balanced_tunnel.extend(grp[:min_count])
    fit_rows = normal_train + balanced_tunnel
    fit_rows.sort(key=lambda x: x["session_id"])
    X = _matrix(fit_rows)
    y = np.asarray([1.0 if r["label"] == "tunnel" else 0.0 for r in fit_rows], dtype=np.float64)
    rounds = [int(r["round"]) for r in fit_rows]
    folds = grouped_folds(rounds, n_folds)

    try:
        import lightgbm  # type: ignore
        have_lgb = True
    except Exception:
        have_lgb = False
    if not have_lgb and not allow_fallback:
        raise C1Error("LightGBM not installed; install requirements.txt or use --allow-non-gate-fallback for non-gate mechanics only")
    model_type = "lightgbm" if have_lgb else "sklearn_hist_gbdt_nongate_fallback"
    candidates = search_candidates(search_evals, seed)
    cv_records: list[dict[str, Any]] = []
    best: tuple[float, str, dict[str, Any]] | None = None
    for params in candidates:
        losses: list[float] = []
        fold_details: list[dict[str, Any]] = []
        for fi, va_idx in enumerate(folds):
            tr_mask = np.ones(len(fit_rows), dtype=bool)
            tr_mask[va_idx] = False
            Xtr, ytr, Xva, yva = X[tr_mask], y[tr_mask], X[va_idx], y[va_idx]
            if len(np.unique(ytr)) < 2:
                raise C1Error("training fold has only one class")
            try:
                m = _fit_lightgbm(Xtr, ytr, params, seed) if model_type == "lightgbm" else _fit_fallback(Xtr, ytr, params, seed)
            except C1Error:
                raise
            except Exception as e:
                raise C1Error(f"model fit failed: {e}") from e
            p = _predict_model(m, model_type, Xva)
            loss = _logloss(yva, p)
            losses.append(loss)
            fold_details.append({"fold": fi, "n_val": int(va_idx.size), "logloss": loss})
        mean_loss = float(np.mean(losses))
        cv_records.append({"params": params, "mean_cv_logloss": mean_loss, "folds": fold_details})
        key = _params_key(params)
        if best is None or (mean_loss, key) < (best[0], best[1]):
            best = (mean_loss, key, params)
    assert best is not None
    best_params = best[2]
    final_model = _fit_lightgbm(X, y, best_params, seed, n_jobs=n_jobs) if model_type == "lightgbm" else _fit_fallback(X, y, best_params, seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    model_file = out / ("model.txt" if model_type == "lightgbm" else "model-nongate.pkl")
    if model_type == "lightgbm":
        final_model.booster_.save_model(str(model_file))
    else:
        with open(model_file, "wb") as f:
            pickle.dump(final_model, f)
    X_cal = _matrix(cal_rows)
    cal_scores = _predict_model(final_model, model_type, X_cal)
    thresholds = {alpha_key(a): calibrate_threshold(cal_scores, a) for a in alphas}
    eligibility_failures = gate_eligibility_failures(model_type, search_evals, n_folds, len(folds))
    gate_eligible = len(eligibility_failures) == 0
    if not gate_eligible:
        model_note = "Non-gate mechanics model"
    elif profile == EVALUATION_PROFILE_CI_SMALL:
        model_note = ("CI-small primary LightGBM model specification (3,000 normal / 360 tunnel, calibration FPR points 5%/10%); "
                      "NOT original C1. Evaluation still requires frozen ci-small corpus/minima, custodian sealing and independent R1/R2.")
    elif profile == EVALUATION_PROFILE_LOW_SPEC:
        model_note = "Low-spec host profile primary LightGBM specification with original C1 statistics; gate still requires frozen corpus, custodian, sealed holdout and independent R1/R2."
    else:
        model_note = "Primary C1 LightGBM specification; gate still requires frozen corpus, custodian, sealed holdout and independent R1/R2."
    meta: dict[str, Any] = {
        "model_version": "c1-model-v1", "created_at_utc": utc_now(),
        "evaluation_profile": profile, "profile_notice": _model_profile_note(profile),
        "gate_eligible": bool(gate_eligible),
        "model_type": model_type,
        "gate_eligibility_failures": eligibility_failures,
        "model_file": model_file.name, "model_file_sha256": sha256_file(model_file),
        "feature_version": FEATURE_VERSION, "feature_names": FEATURE_NAMES,
        "feature_names_sha256": FEATURE_NAMES_SHA256,
        "hyperparameters": best_params, "best_cv_logloss": best[0],
        "selection_metric": PRIMARY_SELECTION_METRIC,
        "search_space": PRIMARY_SEARCH_SPACE, "search_evals": search_evals,
        "seed": seed, "cv_folds": len(folds), "cv_folds_requested": int(n_folds),
        "cv_records": cv_records,
        "thresholds": thresholds, "calibration_negatives": len(cal_rows),
        "calibration_alpha_grid": list(alphas), "alpha_keys": list(alpha_keys_for_profile(profile)),
        "training_counts": {"normal_train": len(normal_train), "tunnel_train_per_group_min": min_count, "tunnel_groups": len(tunnel_groups), "fit_rows": len(fit_rows)},
        "tunnel_group_counts_before_balance": {k: len(v) for k, v in sorted(tunnel_groups.items())},
        "note": model_note,
    }
    write_json(out / "model-meta.json", meta)
    write_json(out / "cv-records.json", cv_records)
    return meta


def load_model(model_dir: Path | str) -> tuple[dict[str, Any], Callable[[np.ndarray], np.ndarray]]:
    md = Path(model_dir)
    meta = read_json(md / "model-meta.json")
    if meta.get("feature_names_sha256") != FEATURE_NAMES_SHA256:
        raise C1Error("model feature schema mismatch")
    model_file = md / meta["model_file"]
    if sha256_file(model_file) != meta.get("model_file_sha256"):
        raise C1Error("model file hash mismatch")
    if meta["model_type"] == "lightgbm":
        try:
            import lightgbm as lgb  # type: ignore
        except Exception as e:
            raise C1Error("LightGBM required to load primary model") from e
        booster = lgb.Booster(model_file=str(model_file))
        def predict(X: np.ndarray) -> np.ndarray:
            return np.asarray(booster.predict(X), dtype=np.float64)
    else:
        with open(model_file, "rb") as f:
            model = pickle.load(f)
        def predict(X: np.ndarray) -> np.ndarray:
            return np.asarray(model.predict_proba(X)[:, 1], dtype=np.float64)
    return meta, predict


def _scores_matrix(rows: list[dict[str, Any]]) -> np.ndarray:
    for row in rows:
        frow = {k: row[k] for k in ("session_id", "extractor_version", "feature_names_sha256", "features") if k in row}
        validate_feature_row(frow)
    return _matrix(rows)


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else float(beta_dist.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(beta_dist.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return (lo, hi)


def roc_auc_binary(y: np.ndarray, scores: np.ndarray) -> float:
    y = np.asarray(y).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    n_pos = int(np.sum(y == 1)); n_neg = int(np.sum(y == 0))
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores), dtype=np.float64)
    sorted_scores = scores[order]
    i = 0
    while i < len(sorted_scores):
        j = i + 1
        while j < len(sorted_scores) and sorted_scores[j] == sorted_scores[i]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        ranks[order[i:j]] = avg_rank
        i = j
    return float((np.sum(ranks[y == 1]) - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def average_precision_binary(y: np.ndarray, scores: np.ndarray) -> float:
    """Average precision with tied scores grouped at the same threshold."""
    y = np.asarray(y).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    n_pos = int(np.sum(y == 1))
    if n_pos == 0:
        return 0.0
    order = np.argsort(-scores, kind="mergesort")
    y_sorted = y[order]
    s_sorted = np.asarray(scores, dtype=np.float64)[order]
    tp = 0; fp = 0; prev_recall = 0.0; ap = 0.0
    i = 0
    while i < len(y_sorted):
        j = i + 1
        while j < len(y_sorted) and s_sorted[j] == s_sorted[i]:
            j += 1
        tp += int(np.sum(y_sorted[i:j] == 1)); fp += int(np.sum(y_sorted[i:j] == 0))
        recall = tp / n_pos
        precision = tp / (tp + fp)
        ap += (recall - prev_recall) * precision
        prev_recall = recall
        i = j
    return float(ap)


def _round_map_from_rows(rows: list[dict[str, Any]], score_by_sid: dict[str, float]) -> dict[int, np.ndarray]:
    by_round: dict[int, list[float]] = defaultdict(list)
    for r in rows:
        if r["session_id"] in score_by_sid:
            by_round[int(r["round"])].append(float(score_by_sid[r["session_id"]]))
    return {k: np.asarray(v, dtype=np.float64) for k, v in sorted(by_round.items()) if v}


def _resample_round_map(rmap: dict[int, np.ndarray], rng: np.random.Generator) -> np.ndarray:
    keys = sorted(rmap)
    if not keys:
        return np.array([], dtype=np.float64)
    choose = rng.integers(0, len(keys), size=len(keys))
    out = []
    for ci in choose:
        arr = rmap[keys[int(ci)]]
        idx = rng.integers(0, arr.size, size=arr.size)
        out.append(arr[idx])
    return np.concatenate(out)


def _resample_strata(strata: dict[str, dict[int, np.ndarray]], rng: np.random.Generator) -> np.ndarray:
    parts = [_resample_round_map(strata[k], rng) for k in sorted(strata)]
    return np.concatenate(parts) if parts else np.array([], dtype=np.float64)


def _tpr_at(scores: np.ndarray, threshold: float) -> float:
    return float(np.mean(scores >= threshold)) if scores.size else float("nan")


def gate_minima_failures(dev_rows: list[dict[str, Any]], holdout_meta_by_sid: dict[str, dict[str, Any]], train_group_map: dict[str, dict[str, str]] | None = None,
                         evaluation_profile: str = EVALUATION_PROFILE_STANDARD) -> list[str]:
    """Check frozen profile sampling minima per candidate/workload, failing closed.

    Standard/low-spec require the original C1 minima; ci-small requires its own lower
    frozen minima (600 calibration, 600 normal holdout, 3,000 normal total, 15 train and
    15 holdout per candidate/workload cell). D rows hide candidate/workload identity, so
    train minima are verified using the custodian-only train_group_map (anonymous
    group_id -> candidate/workload); the map must cover exactly the 12 cells with one
    anonymous group per cell and balanced train counts across cells.
    """
    spec = profile_minima(evaluation_profile)
    need_cal = int(spec["normal_calibration"])
    need_hold = int(spec["normal_holdout"])
    need_total = int(spec["normal_total"])
    need_cell = int(spec["tunnel_per_cell"])
    failures: list[str] = []
    normal_cal = sum(1 for r in dev_rows if r["label"] == "normal" and r["split"] == "calibration")
    normal_train = sum(1 for r in dev_rows if r["label"] == "normal" and r["split"] == "train")
    normal_hold = sum(1 for m in holdout_meta_by_sid.values() if m.get("label") == "normal")
    if normal_cal < need_cal:
        failures.append(f"calibration negatives {normal_cal} < {need_cal}")
    if normal_hold < need_hold:
        failures.append(f"normal holdout {normal_hold} < {need_hold}")
    if normal_cal + normal_train + normal_hold < need_total:
        failures.append(f"normal total {normal_cal + normal_train + normal_hold} < {need_total}")
    cells: dict[tuple[str, str], int] = defaultdict(int)
    for m in holdout_meta_by_sid.values():
        if m.get("label") == "tunnel":
            cells[(m.get("candidate"), m.get("workload"))] += 1
    for cand in ("S2", "U2"):
        for w in WORKLOADS:
            n = cells.get((cand, w), 0)
            if n < need_cell:
                failures.append(f"{cand}/{w} holdout n={n} < {need_cell}")
    train_groups: dict[str, int] = defaultdict(int)
    for r in dev_rows:
        if r["label"] == "tunnel" and r["split"] == "train":
            train_groups[str(r["group_id"])] += 1
    expected_cells = [(c, w) for c in ("S2", "U2") for w in WORKLOADS]
    if not train_group_map:
        failures.append(f"custodian train_group_map missing: cannot verify {need_cell} train sessions per candidate/workload")
        return failures
    cell_groups: dict[tuple[str, str], set[str]] = defaultdict(set)
    for gid, info in train_group_map.items():
        if not isinstance(info, dict) or info.get("candidate") not in ("S2", "U2") or info.get("workload") not in WORKLOADS:
            failures.append(f"train_group_map invalid entry for group {gid}")
            continue
        cell_groups[(str(info["candidate"]), str(info["workload"]))].add(str(gid))
    cell_counts: dict[tuple[str, str], int] = defaultdict(int)
    for gid, n in sorted(train_groups.items()):
        info = train_group_map.get(gid)
        if not isinstance(info, dict) or info.get("candidate") not in ("S2", "U2") or info.get("workload") not in WORKLOADS:
            failures.append(f"tunnel train group {gid} has no valid custodian candidate/workload mapping")
            continue
        cell_counts[(str(info["candidate"]), str(info["workload"]))] += n
    if len(train_groups) != len(expected_cells):
        failures.append(f"tunnel train anonymous groups {len(train_groups)} != expected {len(expected_cells)} (2 candidates x {len(WORKLOADS)} workloads)")
    counts: list[int] = []
    for cell in expected_cells:
        cand, w = cell
        n = cell_counts.get(cell, 0)
        counts.append(n)
        if n < need_cell:
            failures.append(f"train {cand}/{w} n={n} < {need_cell}")
        if len(cell_groups.get(cell, set())) != 1:
            failures.append(f"train {cand}/{w} requires exactly one anonymous train group, got {len(cell_groups.get(cell, set()))}")
    if counts and len(set(counts)) > 1:
        failures.append(f"unbalanced tunnel train counts across candidate/workload cells: min={min(counts)} max={max(counts)}")
    return failures


def primary_gate_status(gate_requested: bool, gate_ok: bool, supported: bool,
                        evaluation_profile: str = EVALUATION_PROFILE_STANDARD) -> str:
    """Status helper: a failed primary criterion must never await R1/R2."""
    profile = normalize_evaluation_profile(evaluation_profile)
    prefix = "C1_CI_SMALL" if profile == EVALUATION_PROFILE_CI_SMALL else "C1"
    if not gate_requested:
        return f"{prefix}_NOT_A_GATE" if profile == EVALUATION_PROFILE_CI_SMALL else "NOT_A_GATE"
    if not gate_ok:
        return f"{prefix}_NOT_PROVEN_BLOCKED"
    if not supported:
        return f"{prefix}_NOT_PROVEN_PRIMARY_CRITERION_NOT_MET"
    return f"{prefix}_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2"


def evaluate_model(
    model_dir: Path | str,
    dev_features_path: Path | str,
    blind_features_path: Path | str,
    holdout_meta_by_sid: dict[str, dict[str, Any]],
    out_dir: Path | str,
    replicates: int = DEFAULT_BOOTSTRAP_REPLICATES,
    seed: int = DEFAULT_SEED,
    enforce_minima: bool = False,
    gate_requested: bool = False,
    train_group_map: dict[str, dict[str, str]] | None = None,
    evaluation_profile: str | None = None,
) -> dict[str, Any]:
    """Score blind holdout once, unseal via provided metadata, compute profile statistics and bootstrap."""
    meta, predict = load_model(model_dir)
    meta_profile = normalize_evaluation_profile(meta.get("evaluation_profile", EVALUATION_PROFILE_STANDARD))
    profile = meta_profile if evaluation_profile is None else normalize_evaluation_profile(evaluation_profile)
    if profile != meta_profile:
        raise C1Error(f"evaluation_profile={profile!r} differs from model metadata profile={meta_profile!r}")
    alphas = profile_alpha_grid(profile)
    alpha_keys = tuple(alpha_key(a) for a in alphas)
    meta_thresholds = meta.get("thresholds")
    if not isinstance(meta_thresholds, dict) or any(ak not in meta_thresholds for ak in alpha_keys):
        raise C1Error(f"model metadata thresholds do not match the {profile} alpha grid {list(alpha_keys)}")
    meta_grid = meta.get("calibration_alpha_grid")
    if meta_grid is not None and [round(float(a), 12) for a in meta_grid] != [round(float(a), 12) for a in alphas]:
        raise C1Error(f"model calibration_alpha_grid {meta_grid!r} differs from {profile} alpha grid {list(alphas)}")
    if meta_grid is None and profile != EVALUATION_PROFILE_STANDARD:
        raise C1Error(f"model metadata missing calibration_alpha_grid for evaluation_profile={profile}")
    if gate_requested and not meta.get("gate_eligible"):
        raise C1Error("gate_requested requires the primary LightGBM specification model, not a mechanics fallback")
    if gate_requested and not enforce_minima:
        raise C1Error("gate_requested requires enforce_minima=True")
    if gate_requested and int(replicates) < DEFAULT_BOOTSTRAP_REPLICATES:
        raise C1Error("gate_requested requires 10,000 cluster-bootstrap replicates")
    dev_rows = load_dev_rows(dev_features_path)
    blind_rows = read_jsonl(blind_features_path)
    if not blind_rows:
        raise C1Error("blind holdout empty")
    blind_ids = [r["session_id"] for r in blind_rows]
    if len(set(blind_ids)) != len(blind_ids):
        raise C1Error("duplicate session_id in blind features")
    X_blind = _scores_matrix(blind_rows)
    blind_scores = predict(X_blind)
    score_by_sid = {sid: float(s) for sid, s in zip(blind_ids, blind_scores)}
    missing_meta = sorted(set(blind_ids) - set(holdout_meta_by_sid))
    extra_meta = sorted(set(holdout_meta_by_sid) - set(blind_ids))
    if missing_meta or extra_meta:
        raise C1Error(f"custodian holdout metadata mismatch missing={missing_meta[:3]} extra={extra_meta[:3]}")
    cal_rows = [r for r in dev_rows if r["split"] == "calibration" and r["label"] == "normal"]
    X_cal = _scores_matrix(cal_rows)
    cal_scores = predict(X_cal)
    thresholds = {ak: calibrate_threshold(cal_scores, float(ak)) for ak in alpha_keys}
    for ak, tv in thresholds.items():
        if abs(float(meta_thresholds[ak]) - tv) > 1e-9:
            raise C1Error(f"stored threshold {ak} inconsistent with calibration negatives")

    # Unseal labels/candidate only after scoring is frozen in memory/file; persist blind score rows first.
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_jsonl(out / "holdout-scores.jsonl", [{"session_id": sid, "score": score_by_sid[sid]} for sid in blind_ids])
    # R1 reproduction and gate adjudication require each source's calibration scores so
    # thresholds and bootstrap intervals can be recomputed per replicate. Publish them
    # together with holdout scores (calibration split is normal-only and never holdout).
    write_jsonl(out / "calibration-scores.jsonl", [
        {"session_id": r["session_id"], "score": float(s)} for r, s in zip(cal_rows, cal_scores)
    ])

    tunnel_by_cell: dict[tuple[str, str], list[tuple[str, float, int]]] = defaultdict(list)
    normal_hold: list[dict[str, Any]] = []
    for sid in blind_ids:
        m = holdout_meta_by_sid[sid]
        sc = score_by_sid[sid]
        if m["label"] == "normal":
            normal_hold.append({"session_id": sid, "score": sc, "round": int(m["round"]), "group_id": m.get("dev_group") or m.get("group_id") or "NG"})
        elif m["label"] == "tunnel":
            tunnel_by_cell[(m["candidate"], m["workload"])].append((sid, sc, int(m["round"])))
        else:
            raise C1Error("holdout metadata invalid label")
    normal_scores = np.asarray([r["score"] for r in normal_hold], dtype=np.float64)
    if normal_scores.size == 0:
        raise C1Error("no normal holdout sessions")
    candidates = sorted({c for (c, w) in tunnel_by_cell})
    workloads_present = sorted({w for (c, w) in tunnel_by_cell})
    point_tpr: dict[str, dict[str, float]] = {}
    point_tpr_ci: dict[str, dict[str, list[float]]] = {}
    for cand in candidates:
        point_tpr[cand] = {}
        point_tpr_ci[cand] = {}
        for w in workloads_present:
            arr = np.asarray([sc for (_, sc, _) in tunnel_by_cell.get((cand, w), [])], dtype=np.float64)
            point_tpr[cand][w] = {kk: _tpr_at(arr, thresholds[kk]) for kk in alpha_keys}
            point_tpr_ci[cand][w] = {}
            for kk in alpha_keys:
                k = int(np.sum(arr >= thresholds[kk])); n = int(arr.size)
                point_tpr_ci[cand][w][kk] = list(clopper_pearson(k, n))
    def pooled_tpr(cand: str, ak: str, arrs_override: dict[str, np.ndarray] | None = None) -> float:
        vals = []
        for w in workloads_present:
            arr = arrs_override[w] if arrs_override is not None else np.asarray([sc for (_, sc, _) in tunnel_by_cell.get((cand, w), [])], dtype=np.float64)
            if arr.size == 0:
                continue
            vals.append(_tpr_at(arr, thresholds[ak]))
        return float(np.mean(vals)) if vals else float("nan")
    pooled = {cand: {ak: pooled_tpr(cand, ak) for ak in alpha_keys} for cand in candidates}
    fpr: dict[str, dict[str, Any]] = {}
    for ak in alpha_keys:
        k = int(np.sum(normal_scores >= thresholds[ak])); n = int(normal_scores.size)
        fpr[ak] = {"rate": k / n, "k": k, "n": n, "clopper_pearson_95": list(clopper_pearson(k, n))}
    # Descriptive ROC/PR for S2/U2/U1 tunnel-vs-normal holdout.
    aucs: dict[str, Any] = {}
    for cand in candidates:
        cand_scores = []
        y = []
        for w in workloads_present:
            for (_, sc, _) in tunnel_by_cell.get((cand, w), []):
                cand_scores.append(sc); y.append(1)
        for r in normal_hold:
            cand_scores.append(r["score"]); y.append(0)
        arr = np.asarray(cand_scores, dtype=np.float64); ya = np.asarray(y, dtype=int)
        aucs[cand] = {"roc_auc": roc_auc_binary(ya, arr), "average_precision": average_precision_binary(ya, arr)}
    # Minima for gate.
    normal_cal_n = len(cal_rows); normal_hold_n = len(normal_hold)
    gate_failures = gate_minima_failures(dev_rows, holdout_meta_by_sid, train_group_map, evaluation_profile=profile) if enforce_minima else []
    if gate_failures and gate_requested:
        raise C1Error(f"{profile} minima not met: " + "; ".join(gate_failures[:8]))
    # Bootstrap structures.
    cal_by_group: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in cal_rows:
        cal_by_group[r["group_id"]].append(r)
    cal_score_by_sid = {r["session_id"]: float(s) for r, s in zip(cal_rows, cal_scores)}
    cal_strata: dict[str, dict[int, np.ndarray]] = {}
    for g, rows_g in cal_by_group.items():
        by_round: dict[int, list[float]] = defaultdict(list)
        for r in rows_g:
            by_round[int(r["round"])].append(cal_score_by_sid[r["session_id"]])
        cal_strata[g] = {k: np.asarray(v, dtype=np.float64) for k, v in sorted(by_round.items()) if v}
    normal_hold_strata: dict[str, dict[int, np.ndarray]] = {}
    ng: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in normal_hold:
        ng[str(r["group_id"])].append(r)
    for g, rows_g in ng.items():
        by_round: dict[int, list[float]] = defaultdict(list)
        for r in rows_g:
            by_round[int(r["round"])].append(float(r["score"]))
        normal_hold_strata[g] = {k: np.asarray(v, dtype=np.float64) for k, v in sorted(by_round.items()) if v}
    tunnel_strata: dict[tuple[str, str], dict[int, np.ndarray]] = {}
    for (cand, w), items in tunnel_by_cell.items():
        by_round: dict[int, list[float]] = defaultdict(list)
        for (_, sc, rr) in items:
            by_round[rr].append(sc)
        tunnel_strata[(cand, w)] = {k: np.asarray(v, dtype=np.float64) for k, v in sorted(by_round.items()) if v}
    rng = np.random.default_rng(int(seed))
    reps = int(replicates)
    deltas: dict[str, np.ndarray] = {ak: np.empty(reps, dtype=np.float64) for ak in alpha_keys}
    fpr_boot: dict[str, np.ndarray] = {ak: np.empty(reps, dtype=np.float64) for ak in alpha_keys}
    boot_tprs: dict[str, dict[str, np.ndarray]] = {c: {ak: np.empty(reps, dtype=np.float64) for ak in alpha_keys} for c in ("S2", "U2")}
    have_primary = all((cand, w) in tunnel_strata for cand in ("S2", "U2") for w in ("W1", "W2", "W3", "W4", "W5", "W6"))
    for b in range(reps):
        cal_res = _resample_strata(cal_strata, rng)
        thr_res = {ak: calibrate_threshold(cal_res, float(ak)) for ak in alpha_keys}
        nh_res = _resample_strata(normal_hold_strata, rng)
        for ak in alpha_keys:
            fpr_boot[ak][b] = float(np.mean(nh_res >= thr_res[ak])) if nh_res.size else 0.0
        if have_primary:
            pooled_res: dict[str, dict[str, float]] = {}
            for cand in ("S2", "U2"):
                pooled_res[cand] = {}
                for ak in alpha_keys:
                    vals = []
                    for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                        arr = _resample_round_map(tunnel_strata[(cand, w)], rng)
                        vals.append(float(np.mean(arr >= thr_res[ak])))
                    pooled_res[cand][ak] = float(np.mean(vals))
                    boot_tprs[cand][ak][b] = pooled_res[cand][ak]
            for ak in alpha_keys:
                deltas[ak][b] = pooled_res["U2"][ak] - pooled_res["S2"][ak]
        else:
            for ak in alpha_keys:
                deltas[ak][b] = float("nan")
    delta_summary: dict[str, Any] = {}
    for ak in alpha_keys:
        if have_primary:
            d = deltas[ak]
            point_delta = pooled["U2"][ak] - pooled["S2"][ak]
            lower = float(np.percentile(d, 5.0))
            delta_summary[ak] = {
                "point": float(point_delta), "mean_bootstrap": float(np.mean(d)),
                "one_sided_95_lower": lower, "one_sided_95_upper": float(np.percentile(d, 95.0)),
                "lower_gt_zero": bool(lower > 0.0),
                "tpr_S2_bootstrap_95ci": [float(np.percentile(boot_tprs["S2"][ak], 2.5)), float(np.percentile(boot_tprs["S2"][ak], 97.5))],
                "tpr_U2_bootstrap_95ci": [float(np.percentile(boot_tprs["U2"][ak], 2.5)), float(np.percentile(boot_tprs["U2"][ak], 97.5))],
            }
        else:
            delta_summary[ak] = {"point": None, "one_sided_95_lower": None, "lower_gt_zero": False, "reason": "S2/U2 missing workload cells"}
    supported = bool(have_primary and all(delta_summary[ak]["lower_gt_zero"] for ak in alpha_keys))
    gate_ok = bool(gate_requested and meta.get("gate_eligible") and not gate_failures)
    status = primary_gate_status(gate_requested, gate_ok, supported, evaluation_profile=profile)
    result: dict[str, Any] = {
        "gate_status": status,
        "evaluation_profile": profile, "profile_notice": _model_profile_note(profile),
        "gate_requested": gate_requested, "enforce_minima": enforce_minima,
        "gate_minima_failures": gate_failures,
        "model_dir": str(model_dir), "model_file_sha256": meta.get("model_file_sha256"),
        "model_gate_eligible": meta.get("gate_eligible"), "model_type": meta.get("model_type"),
        "counts": {"normal_calibration": normal_cal_n, "normal_holdout": normal_hold_n, "tunnel_holdout": sum(len(v) for v in tunnel_by_cell.values()), "candidates": candidates, "workloads": workloads_present},
        "thresholds": thresholds, "alpha_grid": list(alphas),
        "pooled_tpr_equal_workload_weight": pooled, "per_workload_tpr": point_tpr,
        "normal_holdout_fpr": fpr,
        "fpr_bootstrap_95": {ak: [float(np.percentile(fpr_boot[ak], 2.5)), float(np.percentile(fpr_boot[ak], 97.5))] for ak in alpha_keys},
        "delta_U2_minus_S2": delta_summary,
        "descriptive_auc": aucs,
        "bootstrap": {"replicates": reps, "seed": seed, "resample": "cluster bootstrap: rounds with replacement then sessions within round, stratified by normal group_id and candidate x workload; calibration thresholds recomputed per replicate"},
        "criterion_lower_gt_zero_both_alphas": supported,
        "note": ("Non-gate mechanics estimate only; no C1 gate claim. " if not gate_requested else "Primary statistics only; no final C1 gate verdict. ")
                + (f"CI-small reduced statistical profile ({list(alphas)} FPR grid); explicitly NOT original C1. " if profile == EVALUATION_PROFILE_CI_SMALL else "")
                + "Gate requires gate_requested=True, frozen profile corpus/minima, primary LightGBM, sealed custodian, and independent R1/R2.",
    }
    write_json(out / "metrics.json", result)
    return result


def _compare_numeric_trees(a: Any, b: Any, tolerance: float, path: str = "root") -> tuple[float, list[str]]:
    """Compare nested numeric/bool/list/dict values within absolute tolerance."""
    max_diff = 0.0
    mismatches: list[str] = []

    def rec(x: Any, y: Any, p: str) -> None:
        nonlocal max_diff
        if isinstance(x, dict) and isinstance(y, dict):
            if set(x) != set(y):
                mismatches.append(f"{p}: keys differ")
                return
            for k in sorted(set(x)):
                rec(x[k], y[k], f"{p}.{k}")
        elif isinstance(x, list) and isinstance(y, list):
            if len(x) != len(y):
                mismatches.append(f"{p}: length differs")
                return
            for i, (xx, yy) in enumerate(zip(x, y)):
                rec(xx, yy, f"{p}[{i}]")
        elif isinstance(x, bool) or isinstance(y, bool):
            if x is not y:
                mismatches.append(f"{p}: bool {x!r}!={y!r}")
        elif isinstance(x, (int, float)) and isinstance(y, (int, float)):
            fx, fy = float(x), float(y)
            if not (math.isfinite(fx) and math.isfinite(fy)):
                if fx != fy:
                    mismatches.append(f"{p}: nonfinite {x}!={y}")
            else:
                d = abs(fx - fy)
                max_diff = max(max_diff, d)
                if d > tolerance:
                    mismatches.append(f"{p}: diff={d:g}")
        elif x != y:
            mismatches.append(f"{p}: differs")

    rec(a, b, path)
    return max_diff, mismatches


def _primary_model_check(model_meta_path: Path | str | None, evaluator_thresholds: dict[str, float] | None, tolerance: float,
                         evaluation_profile: str = EVALUATION_PROFILE_STANDARD) -> dict[str, Any]:
    profile = normalize_evaluation_profile(evaluation_profile)
    alpha_keys = alpha_keys_for_profile(profile)
    alphas = profile_alpha_grid(profile)
    res: dict[str, Any] = {"provided": False, "path": str(model_meta_path) if model_meta_path else None, "gate_eligible": False,
                           "evaluation_profile": profile, "alpha_grid": list(alphas), "failures": []}
    failures: list[str] = res["failures"]
    if not model_meta_path:
        failures.append("primary model metadata not supplied (--model-meta path/to/model-meta.json)")
        return res
    try:
        meta = read_json(Path(model_meta_path))
    except Exception as e:
        failures.append(f"primary model metadata unreadable: {e}")
        return res
    res["provided"] = True
    meta_profile = meta.get("evaluation_profile", EVALUATION_PROFILE_STANDARD)
    if meta_profile != profile:
        failures.append(f"primary model metadata evaluation_profile={meta_profile!r} differs from {profile!r}")
    meta_grid = meta.get("calibration_alpha_grid")
    if meta_grid is None:
        if profile != EVALUATION_PROFILE_STANDARD:
            failures.append(f"primary model metadata missing calibration_alpha_grid for {profile}")
    elif [round(float(a), 12) for a in meta_grid] != [round(float(a), 12) for a in alphas]:
        failures.append(f"primary model calibration_alpha_grid {meta_grid!r} differs from {profile} alpha grid {list(alphas)}")
    if meta.get("model_type") != "lightgbm":
        failures.append(f"model_type={meta.get('model_type')!r} is not primary lightgbm")
    if meta.get("gate_eligible") is not True:
        failures.append("model gate_eligible is not true")
    if meta.get("cv_folds") != PRIMARY_CV_FOLDS:
        failures.append(f"cv_folds={meta.get('cv_folds')} != frozen {PRIMARY_CV_FOLDS}")
    if meta.get("cv_folds_requested") != PRIMARY_CV_FOLDS:
        failures.append(f"cv_folds_requested={meta.get('cv_folds_requested')} != frozen {PRIMARY_CV_FOLDS}")
    if meta.get("search_evals") != PRIMARY_SEARCH_EVALS:
        failures.append(f"search_evals={meta.get('search_evals')} != frozen {PRIMARY_SEARCH_EVALS}")
    if meta.get("feature_names_sha256") != FEATURE_NAMES_SHA256:
        failures.append("primary model feature schema mismatch")
    if meta.get("gate_eligibility_failures") not in (None, []):
        failures.append(f"model reports gate_eligibility_failures={meta.get('gate_eligibility_failures')!r}")
    meta_thr = meta.get("thresholds")
    if not isinstance(meta_thr, dict):
        failures.append("primary model metadata missing thresholds")
    elif evaluator_thresholds is not None:
        for ak in alpha_keys:
            if ak not in meta_thr:
                failures.append(f"primary model metadata missing threshold {ak}")
            elif abs(float(meta_thr[ak]) - float(evaluator_thresholds[ak])) > tolerance:
                failures.append(f"evaluator threshold {ak} differs from frozen primary model threshold")
    res["gate_eligible"] = len(failures) == 0
    return res


def adjudicate_redteam(
    dev_features_path: Path | str,
    holdout_meta_by_sid: dict[str, dict[str, Any]],
    source_dirs: dict[str, dict[str, Any]],
    out_path: Path | str,
    replicates: int = DEFAULT_BOOTSTRAP_REPLICATES,
    seed: int = DEFAULT_SEED,
    r1_tolerance: float = 1e-9,
    model_meta_path: Path | str | None = None,
    train_group_map: dict[str, dict[str, str]] | None = None,
    allow_small_nongate: bool = False,
    evaluation_profile: str | None = None,
) -> dict[str, Any]:
    """Compute evaluator/R1/R2 metrics after unblinding, failing closed on gaps.

    Each source must provide holdout scores and calibration_scores for every D
    calibration session (R1/R2 calibration scores are required so thresholds and
    bootstrap intervals are recomputed from resampled calibration negatives, matching
    evaluate_model). Supplied thresholds are optional cross-checks and must agree
    with thresholds recomputed from calibration_scores.

    Gate clause support additionally requires: primary model metadata proving the
    frozen LightGBM spec (gate_eligible, 5 CV folds, 24 search evals, feature schema,
    thresholds), full C1 sampling minima (including per-candidate/workload train
    counts via the custodian-only train_group_map), at least 10,000 bootstrap
    replicates, R1 reproduction of scores + thresholds + calibration scores +
    TPR/FPR/CI metrics, and all three sources passing Delta at both alpha levels.
    Sub-10,000 replicates raise C1Error by default; allow_small_nongate=True is an
    explicit engineering-only path that can never support the gate clause/status.
    Lead/reviewer still sign the final verdict.
    """
    tol = float(r1_tolerance)
    reps = int(replicates)
    if reps < DEFAULT_BOOTSTRAP_REPLICATES and not allow_small_nongate:
        raise C1Error(f"adjudicate_redteam requires at least {DEFAULT_BOOTSTRAP_REPLICATES} cluster-bootstrap replicates for gate adjudication; got {reps}")
    bootstrap_sufficient = bool(reps >= DEFAULT_BOOTSTRAP_REPLICATES and not allow_small_nongate)
    if evaluation_profile is not None:
        profile = normalize_evaluation_profile(evaluation_profile)
    elif model_meta_path:
        try:
            meta_probe = read_json(Path(model_meta_path))
        except Exception:
            meta_probe = None
        raw_profile = meta_probe.get("evaluation_profile", EVALUATION_PROFILE_STANDARD) if isinstance(meta_probe, dict) else EVALUATION_PROFILE_STANDARD
        profile = normalize_evaluation_profile(raw_profile)
    else:
        profile = EVALUATION_PROFILE_STANDARD
    alphas = profile_alpha_grid(profile)
    alpha_keys = alpha_keys_for_profile(profile)
    dev_rows = load_dev_rows(dev_features_path)
    cal_rows = [r for r in dev_rows if r["split"] == "calibration" and r["label"] == "normal"]
    if not cal_rows:
        raise C1Error("dev package has no normal calibration rows")
    results: dict[str, Any] = {}
    score_maps: dict[str, dict[str, float]] = {}
    cal_score_maps: dict[str, dict[str, float]] = {}
    for name, cfg in source_dirs.items():
        if not isinstance(cfg, dict) or not cfg.get("scores"):
            raise C1Error(f"{name}: source config needs scores path")
        rows = read_jsonl(Path(cfg["scores"]))
        smap = {r["session_id"]: float(r["score"]) for r in rows}
        if len(smap) != len(rows):
            raise C1Error(f"{name}: duplicate score session_id")
        score_maps[name] = smap
        missing = sorted(set(holdout_meta_by_sid) - set(smap))
        extra = sorted(set(smap) - set(holdout_meta_by_sid))
        if missing or extra:
            raise C1Error(f"{name}: score/session mismatch missing={missing[:3]} extra={extra[:3]}")
        if not cfg.get("calibration_scores"):
            raise C1Error(f"{name}: calibration_scores is required for gate adjudication; fixed-threshold bootstrap intervals are not gate CI")
        crows = read_jsonl(Path(cfg["calibration_scores"]))
        cmap = {r["session_id"]: float(r["score"]) for r in crows}
        if len(cmap) != len(crows):
            raise C1Error(f"{name}: duplicate calibration score session_id")
        if set(cmap) != {r["session_id"] for r in cal_rows}:
            raise C1Error(f"{name}: calibration score IDs do not match dev calibration")
        cal_score_maps[name] = cmap
        thresholds = {ak: calibrate_threshold(np.asarray([cmap[r["session_id"]] for r in cal_rows]), float(ak)) for ak in alpha_keys}
        if cfg.get("thresholds") is not None:
            supplied = cfg["thresholds"]
            for ak in alpha_keys:
                if ak not in supplied:
                    raise C1Error(f"{name}: supplied thresholds missing {ak}")
                if abs(float(supplied[ak]) - thresholds[ak]) > tol:
                    raise C1Error(f"{name}: supplied threshold {ak} inconsistent with calibration_scores")
        tunnel_strata: dict[tuple[str, str], dict[int, np.ndarray]] = {}
        tunnel_arrs: dict[tuple[str, str], np.ndarray] = {}
        tmp: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
        normal_hold: list[tuple[float, int, str]] = []
        for sid, m in holdout_meta_by_sid.items():
            sc = smap[sid]
            if m["label"] == "normal":
                normal_hold.append((sc, int(m["round"]), str(m.get("dev_group") or m.get("group_id") or "NG")))
            elif m["label"] == "tunnel":
                tmp[(m["candidate"], m["workload"])].append((sc, int(m["round"])))
        for key, items in tmp.items():
            tunnel_arrs[key] = np.asarray([sc for sc, _ in items], dtype=np.float64)
            by_r: dict[int, list[float]] = defaultdict(list)
            for sc, rr in items:
                by_r[rr].append(sc)
            tunnel_strata[key] = {k: np.asarray(v, dtype=np.float64) for k, v in sorted(by_r.items())}
        normal_scores = np.asarray([x[0] for x in normal_hold], dtype=np.float64)
        pooled = {}; per_work = {}; per_ci = {}
        for cand in ("S2", "U2"):
            per_work[cand] = {}
            per_ci[cand] = {}
            for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                arr = tunnel_arrs.get((cand, w), np.array([], dtype=np.float64))
                per_work[cand][w] = {ak: _tpr_at(arr, thresholds[ak]) for ak in alpha_keys}
                per_ci[cand][w] = {}
                for ak in alpha_keys:
                    k = int(np.sum(arr >= thresholds[ak])) if arr.size else 0
                    per_ci[cand][w][ak] = list(clopper_pearson(k, int(arr.size)))
            pooled[cand] = {ak: float(np.mean([per_work[cand][w][ak] for w in ("W1", "W2", "W3", "W4", "W5", "W6")])) for ak in alpha_keys}
        fpr = {ak: {"k": int(np.sum(normal_scores >= thresholds[ak])), "n": int(normal_scores.size)} for ak in alpha_keys}
        for ak in fpr:
            fpr[ak]["rate"] = fpr[ak]["k"] / fpr[ak]["n"] if fpr[ak]["n"] else None
            fpr[ak]["clopper_pearson_95"] = list(clopper_pearson(fpr[ak]["k"], fpr[ak]["n"]))
        # Bootstrap Delta; calibration thresholds are always recomputed inside each replicate.
        cal_strata: dict[str, dict[int, np.ndarray]] = {}
        by_g: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in cal_rows:
            by_g[r["group_id"]].append(r)
        for g, rs in by_g.items():
            by_r: dict[int, list[float]] = defaultdict(list)
            for r in rs:
                by_r[int(r["round"])].append(cmap[r["session_id"]])
            cal_strata[g] = {k: np.asarray(v, dtype=np.float64) for k, v in sorted(by_r.items())}
        rng = np.random.default_rng(int(seed))
        reps = int(replicates)
        deltas = {ak: np.empty(reps, dtype=np.float64) for ak in alpha_keys}
        have_primary = all((c, w) in tunnel_strata for c in ("S2", "U2") for w in ("W1", "W2", "W3", "W4", "W5", "W6"))
        for b in range(reps):
            cal_res = _resample_strata(cal_strata, rng)
            thr_res = {ak: calibrate_threshold(cal_res, float(ak)) for ak in alpha_keys}
            if not have_primary:
                for ak in alpha_keys:
                    deltas[ak][b] = float("nan")
                continue
            pooled_res: dict[str, dict[str, float]] = {}
            for cand in ("S2", "U2"):
                pooled_res[cand] = {}
                for ak in alpha_keys:
                    vals = []
                    for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                        arr = _resample_round_map(tunnel_strata[(cand, w)], rng)
                        vals.append(float(np.mean(arr >= thr_res[ak])))
                    pooled_res[cand][ak] = float(np.mean(vals))
            for ak in alpha_keys:
                deltas[ak][b] = pooled_res["U2"][ak] - pooled_res["S2"][ak]
        ds = {}
        for ak in alpha_keys:
            pt = pooled["U2"][ak] - pooled["S2"][ak] if have_primary else None
            lo = float(np.percentile(deltas[ak], 5.0)) if have_primary else None
            hi = float(np.percentile(deltas[ak], 95.0)) if have_primary else None
            ds[ak] = {"point": pt, "one_sided_95_lower": lo, "one_sided_95_upper": hi, "lower_gt_zero": bool(lo is not None and lo > 0.0)}
        results[name] = {
            "thresholds": thresholds, "pooled_tpr_equal_workload_weight": pooled,
            "per_workload_tpr": per_work, "per_workload_tpr_ci": per_ci,
            "normal_holdout_fpr": fpr, "delta_U2_minus_S2": ds,
            "criterion_lower_gt_zero_both_alphas": bool(have_primary and all(ds[ak]["lower_gt_zero"] for ak in alpha_keys)),
            "bootstrap": {"replicates": reps, "seed": seed, "resample": "cluster bootstrap: rounds with replacement then sessions within round, stratified by normal group_id and candidate x workload; calibration thresholds recomputed per replicate from supplied calibration_scores"},
        }
    evaluator_thresholds = results["evaluator"]["thresholds"] if "evaluator" in results else None
    model_check = _primary_model_check(model_meta_path, evaluator_thresholds, tol, evaluation_profile=profile)
    r1_match: dict[str, Any] | None = None
    if "evaluator" in score_maps and "r1" in score_maps:
        common = sorted(set(score_maps["evaluator"]) & set(score_maps["r1"]))
        max_abs = max((abs(score_maps["evaluator"][s] - score_maps["r1"][s]) for s in common), default=float("inf"))
        scores_match = bool(len(common) == len(holdout_meta_by_sid) and max_abs <= tol)
        th_diff, th_mismatch = _compare_numeric_trees(results["evaluator"]["thresholds"], results["r1"]["thresholds"], tol, "thresholds")
        cal_diff, cal_mismatch = _compare_numeric_trees(cal_score_maps["evaluator"], cal_score_maps["r1"], tol, "calibration_scores")
        metric_fields = ("pooled_tpr_equal_workload_weight", "per_workload_tpr", "per_workload_tpr_ci", "normal_holdout_fpr", "delta_U2_minus_S2")
        eval_sub = {k: results["evaluator"][k] for k in metric_fields}
        r1_sub = {k: results["r1"][k] for k in metric_fields}
        metric_diff, metric_mismatch = _compare_numeric_trees(eval_sub, r1_sub, tol, "metrics")
        r1_match = {
            "max_abs_diff": max_abs, "tolerance": tol, "scores_match": scores_match, "n_common": len(common),
            "thresholds_evaluator": results["evaluator"]["thresholds"], "thresholds_r1": results["r1"]["thresholds"],
            "thresholds_max_abs_diff": th_diff, "thresholds_match": len(th_mismatch) == 0,
            "calibration_max_abs_diff": cal_diff, "calibration_scores_match": len(cal_mismatch) == 0, "n_calibration": len(cal_rows),
            "metrics_max_abs_diff": metric_diff, "metrics_match": len(metric_mismatch) == 0,
            "mismatches": (th_mismatch + cal_mismatch + metric_mismatch)[:30],
            "all_match": bool(scores_match and len(th_mismatch) == 0 and len(cal_mismatch) == 0 and len(metric_mismatch) == 0),
        }
    required = ("evaluator", "r1", "r2")
    required_present = all(k in results for k in required)
    all_present_sources_pass = bool(results) and all(v["criterion_lower_gt_zero_both_alphas"] for v in results.values())
    minima_failures = gate_minima_failures(dev_rows, holdout_meta_by_sid, train_group_map, evaluation_profile=profile)
    readiness_failures: list[str] = []
    for k in required:
        if k not in results:
            readiness_failures.append(f"missing required source: {k}")
    for f in model_check.get("failures", []):
        readiness_failures.append(f"primary_model: {f}")
    for f in minima_failures:
        readiness_failures.append(f"minima: {f}")
    if not bootstrap_sufficient:
        readiness_failures.append(f"bootstrap replicates {reps} < {DEFAULT_BOOTSTRAP_REPLICATES} (or explicit non-gate engineering path)")
    if r1_match is None:
        readiness_failures.append("R1 reproduction unavailable (evaluator and r1 required)")
    elif not r1_match["all_match"]:
        readiness_failures.append("R1 reproduction mismatch (scores/thresholds/calibration/metrics)")
    for k in required:
        if k in results and not results[k]["criterion_lower_gt_zero_both_alphas"]:
            readiness_failures.append(f"{k}: separation criterion not met at both alphas")
    clause = bool(
        required_present and model_check["gate_eligible"] and not minima_failures
        and bootstrap_sufficient
        and r1_match is not None and r1_match["all_match"]
        and all(results[k]["criterion_lower_gt_zero_both_alphas"] for k in required)
    )
    prefix = "C1_CI_SMALL" if profile == EVALUATION_PROFILE_CI_SMALL else "C1"
    # Legacy adjudication_status values never carried the "C1_" prefix; keep
    # them byte-for-byte for standard/low-spec, and only prefix ci-small.
    adjud_prefix = "C1_CI_SMALL" if profile == EVALUATION_PROFILE_CI_SMALL else ""
    out = {
        "evaluation_profile": profile, "profile_notice": _model_profile_note(profile), "alpha_grid": list(alphas),
        "gate_status": f"{prefix}_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF" if clause else f"{prefix}_NOT_PROVEN_BLOCKED",
        "adjudication_status": ((f"{adjud_prefix}_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF" if clause else f"{adjud_prefix}_NOT_PROVEN_BLOCKED") if adjud_prefix else ("REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF" if clause else "NOT_PROVEN_BLOCKED")),
        "sources": results,
        "r1_reproduction": r1_match,
        "primary_model_gate_check": model_check,
        "gate_minima_failures": minima_failures,
        "gate_readiness_failures": readiness_failures,
        "required_sources_for_gate": list(required),
        "all_required_present": required_present,
        "all_present_sources_pass": all_present_sources_pass,
        "gate_redteam_clause_supported": clause,
        "bootstrap_replicates_sufficient": bootstrap_sufficient,
        "nongate_engineering_path": bool(allow_small_nongate),
        "train_group_map_groups": len(train_group_map or {}),
        "note": ("Fail-closed computed helper; lead/reviewer sign final verdict. Requires supplied calibration_scores for every source, primary model metadata, "
                 "full per-candidate/workload profile minima (custodian train_group_map), >=10,000 bootstrap replicates, R1 reproduction of scores+thresholds+calibration+TPR/FPR/CI, "
                 "and all three sources passing Delta at both profile alphas. CI-small results are NOT original C1."
                 if profile == EVALUATION_PROFILE_CI_SMALL else
                 "Fail-closed computed helper; lead/reviewer sign final verdict. Requires supplied calibration_scores for every source, primary model metadata, full per-candidate/workload C1 minima (custodian train_group_map), >=10,000 bootstrap replicates, R1 reproduction of scores+thresholds+calibration+TPR/FPR/CI, and all three sources passing Delta at both alphas."),
    }
    write_json(out_path, out)
    return out
