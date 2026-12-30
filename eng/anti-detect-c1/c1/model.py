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
    ALPHA_GRID, C1Error, DEFAULT_BOOTSTRAP_REPLICATES, DEFAULT_SEED, FEATURE_VERSION,
    MIN_HOLDOUT_TUNNEL_PER_CELL, MIN_NORMAL_HOLDOUT, MIN_NORMAL_TOTAL,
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
    return "0.001" if abs(alpha - 0.001) < 1e-12 else "0.010" if abs(alpha - 0.01) < 1e-12 else f"{alpha:g}"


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


def train_primary(
    dev_features_path: Path | str,
    out_dir: Path | str,
    search_evals: int = PRIMARY_SEARCH_EVALS,
    seed: int = DEFAULT_SEED,
    allow_fallback: bool = False,
    n_folds: int = PRIMARY_CV_FOLDS,
    n_jobs: int = 1,
) -> dict[str, Any]:
    """Train binary tunnel-vs-normal GBDT on train split only, calibrate on calibration split."""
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
    thresholds = {alpha_key(a): calibrate_threshold(cal_scores, a) for a in ALPHA_GRID}
    gate_eligible = (model_type == "lightgbm") and search_evals >= PRIMARY_SEARCH_EVALS and search_evals == PRIMARY_SEARCH_EVALS
    meta: dict[str, Any] = {
        "model_version": "c1-model-v1", "created_at_utc": utc_now(),
        "gate_eligible": bool(gate_eligible),
        "model_type": model_type,
        "model_file": model_file.name, "model_file_sha256": sha256_file(model_file),
        "feature_version": FEATURE_VERSION, "feature_names": FEATURE_NAMES,
        "feature_names_sha256": FEATURE_NAMES_SHA256,
        "hyperparameters": best_params, "best_cv_logloss": best[0],
        "selection_metric": PRIMARY_SELECTION_METRIC,
        "search_space": PRIMARY_SEARCH_SPACE, "search_evals": search_evals,
        "seed": seed, "cv_folds": len(folds), "cv_records": cv_records,
        "thresholds": thresholds, "calibration_negatives": len(cal_rows),
        "calibration_alpha_grid": list(ALPHA_GRID),
        "training_counts": {"normal_train": len(normal_train), "tunnel_train_per_group_min": min_count, "tunnel_groups": len(tunnel_groups), "fit_rows": len(fit_rows)},
        "tunnel_group_counts_before_balance": {k: len(v) for k, v in sorted(tunnel_groups.items())},
        "note": "Non-gate mechanics model" if not gate_eligible else "Primary C1 LightGBM specification; gate still requires frozen corpus, custodian, sealed holdout and independent R1/R2.",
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
) -> dict[str, Any]:
    """Score blind holdout once, unseal via provided metadata, compute C1 statistics and bootstrap."""
    meta, predict = load_model(model_dir)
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
    thresholds = {ak: calibrate_threshold(cal_scores, float(ak)) for ak in ("0.001", "0.010")}
    for ak, tv in thresholds.items():
        if abs(float(meta["thresholds"][ak]) - tv) > 1e-9:
            raise C1Error(f"stored threshold {ak} inconsistent with calibration negatives")

    # Unseal labels/candidate only after scoring is frozen in memory/file; persist blind score rows first.
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_jsonl(out / "holdout-scores.jsonl", [{"session_id": sid, "score": score_by_sid[sid]} for sid in blind_ids])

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
            ak = alpha_key(ALPHA_GRID[0])
            point_tpr[cand][w] = {kk: _tpr_at(arr, thresholds[kk]) for kk in ("0.001", "0.010")}
            point_tpr_ci[cand][w] = {}
            for kk in ("0.001", "0.010"):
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
    pooled = {cand: {ak: pooled_tpr(cand, ak) for ak in ("0.001", "0.010")} for cand in candidates}
    fpr: dict[str, dict[str, Any]] = {}
    for ak in ("0.001", "0.010"):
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
    gate_failures: list[str] = []
    normal_cal_n = len(cal_rows); normal_hold_n = len(normal_hold)
    if enforce_minima:
        if normal_cal_n < 6000:
            gate_failures.append(f"calibration negatives {normal_cal_n} < 6000")
        if normal_hold_n < MIN_NORMAL_HOLDOUT:
            gate_failures.append(f"normal holdout {normal_hold_n} < {MIN_NORMAL_HOLDOUT}")
        if normal_cal_n + len([r for r in dev_rows if r["split"] == "train" and r["label"] == "normal"]) + normal_hold_n < MIN_NORMAL_TOTAL:
            gate_failures.append(f"normal total < {MIN_NORMAL_TOTAL}")
        for cand in ("S2", "U2"):
            for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                n = len(tunnel_by_cell.get((cand, w), []))
                if n < MIN_HOLDOUT_TUNNEL_PER_CELL:
                    gate_failures.append(f"{cand}/{w} holdout n={n} < {MIN_HOLDOUT_TUNNEL_PER_CELL}")
        if gate_failures and gate_requested:
            raise C1Error("C1 minima not met: " + "; ".join(gate_failures[:8]))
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
    deltas: dict[str, np.ndarray] = {ak: np.empty(reps, dtype=np.float64) for ak in ("0.001", "0.010")}
    fpr_boot: dict[str, np.ndarray] = {ak: np.empty(reps, dtype=np.float64) for ak in ("0.001", "0.010")}
    boot_tprs: dict[str, dict[str, np.ndarray]] = {c: {ak: np.empty(reps, dtype=np.float64) for ak in ("0.001", "0.010")} for c in ("S2", "U2")}
    have_primary = all((cand, w) in tunnel_strata for cand in ("S2", "U2") for w in ("W1", "W2", "W3", "W4", "W5", "W6"))
    for b in range(reps):
        cal_res = _resample_strata(cal_strata, rng)
        thr_res = {ak: calibrate_threshold(cal_res, float(ak)) for ak in ("0.001", "0.010")}
        nh_res = _resample_strata(normal_hold_strata, rng)
        for ak in ("0.001", "0.010"):
            fpr_boot[ak][b] = float(np.mean(nh_res >= thr_res[ak])) if nh_res.size else 0.0
        if have_primary:
            pooled_res: dict[str, dict[str, float]] = {}
            for cand in ("S2", "U2"):
                pooled_res[cand] = {}
                for ak in ("0.001", "0.010"):
                    vals = []
                    for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                        arr = _resample_round_map(tunnel_strata[(cand, w)], rng)
                        vals.append(float(np.mean(arr >= thr_res[ak])))
                    pooled_res[cand][ak] = float(np.mean(vals))
                    boot_tprs[cand][ak][b] = pooled_res[cand][ak]
            for ak in ("0.001", "0.010"):
                deltas[ak][b] = pooled_res["U2"][ak] - pooled_res["S2"][ak]
        else:
            for ak in ("0.001", "0.010"):
                deltas[ak][b] = float("nan")
    delta_summary: dict[str, Any] = {}
    for ak in ("0.001", "0.010"):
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
    supported = bool(have_primary and all(delta_summary[ak]["lower_gt_zero"] for ak in ("0.001", "0.010")))
    gate_ok = bool(gate_requested and meta.get("gate_eligible") and not gate_failures)
    result: dict[str, Any] = {
        "gate_status": "NOT_A_GATE" if not gate_ok else "C1_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2",
        "gate_requested": gate_requested, "enforce_minima": enforce_minima,
        "gate_minima_failures": gate_failures,
        "model_dir": str(model_dir), "model_file_sha256": meta.get("model_file_sha256"),
        "model_gate_eligible": meta.get("gate_eligible"), "model_type": meta.get("model_type"),
        "counts": {"normal_calibration": normal_cal_n, "normal_holdout": normal_hold_n, "tunnel_holdout": sum(len(v) for v in tunnel_by_cell.values()), "candidates": candidates, "workloads": workloads_present},
        "thresholds": thresholds, "alpha_grid": list(ALPHA_GRID),
        "pooled_tpr_equal_workload_weight": pooled, "per_workload_tpr": point_tpr,
        "normal_holdout_fpr": fpr,
        "fpr_bootstrap_95": {ak: [float(np.percentile(fpr_boot[ak], 2.5)), float(np.percentile(fpr_boot[ak], 97.5))] for ak in ("0.001", "0.010")},
        "delta_U2_minus_S2": delta_summary,
        "descriptive_auc": aucs,
        "bootstrap": {"replicates": reps, "seed": seed, "resample": "cluster bootstrap: rounds with replacement then sessions within round, stratified by normal group_id and candidate x workload; calibration thresholds recomputed per replicate"},
        "criterion_lower_gt_zero_both_alphas": supported,
        "note": "Non-gate mechanics estimate only; no C1 gate claim. Gate requires gate_requested=True, frozen corpus/minima, primary LightGBM, sealed custodian, and independent R1/R2.",
    }
    write_json(out / "metrics.json", result)
    return result


def adjudicate_redteam(
    dev_features_path: Path | str,
    holdout_meta_by_sid: dict[str, dict[str, Any]],
    source_dirs: dict[str, dict[str, Any]],
    out_path: Path | str,
    replicates: int = DEFAULT_BOOTSTRAP_REPLICATES,
    seed: int = DEFAULT_SEED,
    r1_tolerance: float = 1e-9,
) -> dict[str, Any]:
    """Compute evaluator/R1/R2 metrics from sealed score files after unblinding.

    Each source dict: {"scores": path to holdout score JSONL, "calibration_scores": optional path to
    score JSONL for dev calibration session_ids (row {session_id, score}); "thresholds": optional
    {"0.001": float, "0.010": float}}. R1 may omit calibration scores/thresholds only if
    thresholds are supplied (frozen evaluator thresholds). R2 should supply calibration_scores.
    """
    dev_rows = load_dev_rows(dev_features_path)
    cal_rows = [r for r in dev_rows if r["split"] == "calibration" and r["label"] == "normal"]
    results: dict[str, Any] = {}
    score_maps: dict[str, dict[str, float]] = {}
    for name, cfg in source_dirs.items():
        rows = read_jsonl(Path(cfg["scores"]))
        smap = {r["session_id"]: float(r["score"]) for r in rows}
        if len(smap) != len(rows):
            raise C1Error(f"{name}: duplicate score session_id")
        score_maps[name] = smap
        missing = sorted(set(holdout_meta_by_sid) - set(smap))
        extra = sorted(set(smap) - set(holdout_meta_by_sid))
        if missing or extra:
            raise C1Error(f"{name}: score/session mismatch missing={missing[:3]} extra={extra[:3]}")
        if cfg.get("calibration_scores"):
            crows = read_jsonl(Path(cfg["calibration_scores"]))
            cmap = {r["session_id"]: float(r["score"]) for r in crows}
            if set(cmap) != {r["session_id"] for r in cal_rows}:
                raise C1Error(f"{name}: calibration score IDs do not match dev calibration")
        elif cfg.get("thresholds"):
            cmap = None
        else:
            raise C1Error(f"{name}: needs calibration_scores or thresholds")
        thresholds = {ak: calibrate_threshold(np.asarray([cmap[r["session_id"]] for r in cal_rows]), float(ak)) for ak in ("0.001", "0.010")} if cmap is not None else {ak: float(cfg["thresholds"][ak]) for ak in ("0.001", "0.010")}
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
            for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                arr = tunnel_arrs.get((cand, w), np.array([], dtype=np.float64))
                per_work[cand][w] = {ak: _tpr_at(arr, thresholds[ak]) for ak in ("0.001", "0.010")}
            pooled[cand] = {ak: float(np.mean([per_work[cand][w][ak] for w in ("W1", "W2", "W3", "W4", "W5", "W6")])) for ak in ("0.001", "0.010")}
        fpr = {ak: {"k": int(np.sum(normal_scores >= thresholds[ak])), "n": int(normal_scores.size)} for ak in ("0.001", "0.010")}
        for ak in fpr:
            fpr[ak]["rate"] = fpr[ak]["k"] / fpr[ak]["n"] if fpr[ak]["n"] else None
            fpr[ak]["clopper_pearson_95"] = list(clopper_pearson(fpr[ak]["k"], fpr[ak]["n"]))
        # Bootstrap delta; calibration strata for this source.
        cal_strata: dict[str, dict[int, np.ndarray]] = {}
        if cmap is not None:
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
        deltas = {ak: np.empty(reps, dtype=np.float64) for ak in ("0.001", "0.010")}
        have_primary = all((c, w) in tunnel_strata for c in ("S2", "U2") for w in ("W1", "W2", "W3", "W4", "W5", "W6"))
        for b in range(reps):
            if cmap is not None:
                cal_res = _resample_strata(cal_strata, rng)
                thr_res = {ak: calibrate_threshold(cal_res, float(ak)) for ak in ("0.001", "0.010")}
            else:
                thr_res = thresholds
            if not have_primary:
                for ak in ("0.001", "0.010"):
                    deltas[ak][b] = float("nan")
                continue
            pooled_res: dict[str, dict[str, float]] = {}
            for cand in ("S2", "U2"):
                pooled_res[cand] = {}
                for ak in ("0.001", "0.010"):
                    vals = []
                    for w in ("W1", "W2", "W3", "W4", "W5", "W6"):
                        arr = _resample_round_map(tunnel_strata[(cand, w)], rng)
                        vals.append(float(np.mean(arr >= thr_res[ak])))
                    pooled_res[cand][ak] = float(np.mean(vals))
            for ak in ("0.001", "0.010"):
                deltas[ak][b] = pooled_res["U2"][ak] - pooled_res["S2"][ak]
        ds = {}
        for ak in ("0.001", "0.010"):
            pt = pooled["U2"][ak] - pooled["S2"][ak] if have_primary else None
            lo = float(np.percentile(deltas[ak], 5.0)) if have_primary else None
            ds[ak] = {"point": pt, "one_sided_95_lower": lo, "lower_gt_zero": bool(lo is not None and lo > 0.0)}
        results[name] = {"thresholds": thresholds, "pooled_tpr_equal_workload_weight": pooled, "per_workload_tpr": per_work, "normal_holdout_fpr": fpr, "delta_U2_minus_S2": ds, "criterion_lower_gt_zero_both_alphas": bool(have_primary and all(ds[ak]["lower_gt_zero"] for ak in ("0.001", "0.010"))), "bootstrap": {"replicates": reps, "seed": seed}}
    r1_match = None
    if "evaluator" in score_maps and "r1" in score_maps:
        common = sorted(set(score_maps["evaluator"]) & set(score_maps["r1"]))
        max_abs = max((abs(score_maps["evaluator"][s] - score_maps["r1"][s]) for s in common), default=float("inf"))
        r1_match = {"max_abs_diff": max_abs, "tolerance": r1_tolerance, "scores_match": bool(max_abs <= r1_tolerance), "n_common": len(common)}
    required_present = all(k in results for k in ("evaluator", "r1", "r2"))
    out = {"gate_status": "C1_REDTEAM_ADJUDICATION", "sources": results, "r1_reproduction": r1_match, "required_sources_for_gate": ["evaluator", "r1", "r2"], "all_required_present": required_present, "all_present_sources_pass": all(v["criterion_lower_gt_zero_both_alphas"] for v in results.values()), "gate_redteam_clause_supported": bool(required_present and r1_match and r1_match.get("scores_match") and all(v["criterion_lower_gt_zero_both_alphas"] for v in results.values())), "note": "C1 gate requires primary evaluator C1 pass plus R1/R2 separation in same direction at both FPR targets; this file records computed statistics, lead/reviewer sign the verdict."}
    write_json(out_path, out)
    return out

