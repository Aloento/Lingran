"""Command-line wrappers for C1 train/evaluate/adjudicate preparation."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .common import C1Error, DEFAULT_BOOTSTRAP_REPLICATES, DEFAULT_SEED, read_json
from .custody import decrypt_custodian_bundle
from .model import adjudicate_redteam, evaluate_model, train_primary


def load_custodian_payload(path: Path | str, key_hex: str | None = None) -> dict:
    """Return the full custodian payload (labels + train_group_map) in memory."""
    obj = read_json(path)
    if obj.get("encrypted"):
        if key_hex is None:
            key_hex = os.environ.get("C1_CUSTODIAN_KEY_HEX")
        return decrypt_custodian_bundle(obj, key_hex)
    return json.loads(obj["data"])


def load_custodian_labels(path: Path | str, key_hex: str | None = None) -> dict:
    return load_custodian_payload(path, key_hex)["labels"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C1 classifier/statistics CLI (prep; gate requires approved manifest)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train", help="train primary LightGBM on D train, calibrate on D calibration")
    t.add_argument("--dev", required=True, help="development-D/features.jsonl")
    t.add_argument("--out", required=True)
    t.add_argument("--search-evals", type=int, default=24)
    t.add_argument("--seed", type=int, default=DEFAULT_SEED)
    t.add_argument("--n-folds", type=int, default=5)
    t.add_argument("--n-jobs", type=int, default=1)
    t.add_argument("--nongate-fallback", action="store_true", help="explicitly allow sklearn fallback; output is not gate eligible")
    ev = sub.add_parser("evaluate", help="score blind B once and compute C1 statistics")
    ev.add_argument("--model-dir", required=True); ev.add_argument("--dev", required=True); ev.add_argument("--blind", required=True)
    ev.add_argument("--custodian-labels", required=True); ev.add_argument("--out", required=True)
    ev.add_argument("--replicates", type=int, default=DEFAULT_BOOTSTRAP_REPLICATES); ev.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ev.add_argument("--enforce-minima", action="store_true"); ev.add_argument("--gate-requested", action="store_true")
    ad = sub.add_parser("adjudicate", help="compute evaluator/R1/R2 statistics after blind scoring and unblinding")
    ad.add_argument("--dev", required=True); ad.add_argument("--custodian-labels", required=True); ad.add_argument("--sources-json", required=True); ad.add_argument("--out", required=True)
    ad.add_argument("--replicates", type=int, default=DEFAULT_BOOTSTRAP_REPLICATES); ad.add_argument("--seed", type=int, default=DEFAULT_SEED); ad.add_argument("--r1-tolerance", type=float, default=1e-9)
    ad.add_argument("--model-meta", default=None, help="frozen primary model-meta.json for gate eligibility check")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "train":
            meta = train_primary(args.dev, args.out, search_evals=args.search_evals, seed=args.seed, allow_fallback=args.nongate_fallback, n_folds=args.n_folds, n_jobs=args.n_jobs)
            print(json.dumps({"gate_eligible": meta["gate_eligible"], "model_type": meta["model_type"], "thresholds": meta["thresholds"], "best_cv_logloss": meta["best_cv_logloss"], "training_counts": meta["training_counts"]}, indent=2)); return 0
        payload = load_custodian_payload(args.custodian_labels)
        labels = payload["labels"]
        train_group_map = payload.get("train_group_map")
        if args.cmd == "evaluate":
            res = evaluate_model(args.model_dir, args.dev, args.blind, labels, args.out, replicates=args.replicates, seed=args.seed, enforce_minima=args.enforce_minima, gate_requested=args.gate_requested, train_group_map=train_group_map)
            print(json.dumps({"gate_status": res["gate_status"], "criterion_lower_gt_zero_both_alphas": res["criterion_lower_gt_zero_both_alphas"], "delta": res["delta_U2_minus_S2"], "thresholds": res["thresholds"]}, indent=2)); return 0
        sources = read_json(args.sources_json)
        res = adjudicate_redteam(args.dev, labels, sources, args.out, replicates=args.replicates, seed=args.seed, r1_tolerance=args.r1_tolerance, model_meta_path=args.model_meta, train_group_map=train_group_map)
        print(json.dumps({"gate_status": res["gate_status"], "r1_reproduction": res["r1_reproduction"], "primary_model_gate_check": res["primary_model_gate_check"], "gate_minima_failures": res["gate_minima_failures"], "gate_redteam_clause_supported": res["gate_redteam_clause_supported"], "all_present_sources_pass": res["all_present_sources_pass"], "criteria": {k: v["criterion_lower_gt_zero_both_alphas"] for k, v in res["sources"].items()}}, indent=2)); return 0
    except C1Error as e:
        print(f"C1_ERROR: {e}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
