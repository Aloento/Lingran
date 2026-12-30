"""Custodian packages D (development) and B (blind holdout) with label-strip checks."""
from __future__ import annotations

import base64
import json
import os
from collections import defaultdict
from pathlib import Path
from typing import Any

from .common import C1Error, canonical_json, read_jsonl, sha256_file, sha256_text, utc_now, write_json, write_jsonl
from .features import FEATURE_NAMES_SHA256, FEATURE_VERSION, validate_feature_row

D_META_KEYS = ("session_id", "label", "split", "group_id", "round")
BLIND_ROW_KEYS = {"session_id", "extractor_version", "feature_names_sha256", "features"}
BLIND_FORBIDDEN_KEYS = {"label", "candidate", "workload", "profile", "round", "block", "split", "dev_group", "run_id"}


def _scan_keys_recursive(obj: Any, forbidden: set[str], path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in forbidden:
                hits.append(f"{path}.{k}")
            hits.extend(_scan_keys_recursive(v, forbidden, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits.extend(_scan_keys_recursive(v, forbidden, f"{path}[{i}]"))
    return hits


def blind_check(feature_rows: list[dict[str, Any]], raw_rows_by_sid: dict[str, list[dict[str, Any]]] | None = None) -> dict[str, Any]:
    """Fail if any non-allowlisted key appears in blind holdout features/raw shapes."""
    violations: list[str] = []
    for row in feature_rows:
        if set(row.keys()) != BLIND_ROW_KEYS:
            violations.append(f"blind feature keys invalid for {row.get("session_id")}: {sorted(row.keys())}")
        validate_feature_row(row)
        violations.extend(_scan_keys_recursive(row, BLIND_FORBIDDEN_KEYS))
    n_raw = 0
    if raw_rows_by_sid:
        raw_allowed = {"session_id", "direction", "relative_time_us", "packet_wire_length", "ip_payload_length", "udp_datagram_boundary"}
        for sid, rows in raw_rows_by_sid.items():
            for r in rows:
                if set(r.keys()) != raw_allowed:
                    violations.append(f"blind raw keys invalid for {sid}")
                n_raw += 1
    return {"ok": len(violations) == 0, "violations": violations[:20], "feature_rows": len(feature_rows), "raw_rows": n_raw}


def _try_encrypt(data: bytes, key_hex: str | None, require: bool) -> dict[str, Any]:
    """Seal labels with cryptography.fernet when available; otherwise fail closed if required."""
    try:
        import cryptography.fernet  # type: ignore
    except Exception as e:
        if require:
            raise C1Error("custodian label encryption requires the cryptography package (pip install -r requirements.txt)") from e
        return {"encrypted": False, "reason": "cryptography package unavailable; non-gate prep package only", "data": data.decode("utf-8")}
    if not key_hex:
        if require:
            raise C1Error("encryption requested but no custodian key supplied")
        return {"encrypted": False, "reason": "no custodian key supplied; non-gate prep package only", "data": data.decode("utf-8")}
    key = bytes.fromhex(key_hex)
    if len(key) != 32:
        raise C1Error("custodian key must be 32-byte hex")
    token = cryptography.fernet.Fernet(base64.urlsafe_b64encode(key)).encrypt(data)
    return {"encrypted": True, "scheme": "fernet", "token": token.decode("ascii")}


def decrypt_custodian_bundle(sealed: dict[str, Any], key_hex: str | None) -> dict[str, Any]:
    """Custodian-side in-memory decryption of a Fernet-sealed labels bundle.

    The key is supplied at runtime (for the CLI: environment variable
    C1_CUSTODIAN_KEY_HEX) and is never written to artifacts or logs. Raises a
    fail-closed C1Error if cryptography is unavailable, the key is missing/wrong,
    or the token/scheme is malformed.
    """
    if not sealed.get("encrypted"):
        raise C1Error("custodian bundle is not encrypted")
    if sealed.get("scheme") != "fernet":
        raise C1Error(f"unsupported custodian encryption scheme: {sealed.get('scheme')!r}")
    if not key_hex:
        raise C1Error("custodian bundle is encrypted; provide key via C1_CUSTODIAN_KEY_HEX (never store key in artifacts)")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as e:
        raise C1Error("custodian key must be 32-byte hex") from e
    if len(key) != 32:
        raise C1Error("custodian key must be 32-byte hex")
    try:
        import cryptography.fernet  # type: ignore
    except Exception as e:
        raise C1Error("custodian label decryption requires the cryptography package (pip install -r requirements.txt)") from e
    try:
        plaintext = cryptography.fernet.Fernet(base64.urlsafe_b64encode(key)).decrypt(str(sealed["token"]).encode("ascii"))
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as e:
        raise C1Error("custodian bundle decryption failed (wrong key or corrupted token)") from e
    if not isinstance(payload, dict) or not isinstance(payload.get("labels"), dict):
        raise C1Error("decrypted custodian payload missing labels mapping")
    return payload


def build_packages(
    out_dir: Path | str,
    tunnel_schedule: dict[str, Any],
    normal_schedule: dict[str, Any],
    features_by_sid: dict[str, dict[str, Any]],
    raw_shape_dir: Path | str | None = None,
    encrypt: bool = False,
    custodian_key_hex: str | None = None,
    gate_status: str = "NOT_A_GATE",
) -> dict[str, Any]:
    """Write D and B packages and a custodian-only label bundle; return manifest."""
    if gate_status != "NOT_A_GATE" and not encrypt:
        raise C1Error("gate-status packages require encrypt=True and a custodian key")
    out = Path(out_dir)
    if out.exists() and any(out.iterdir()):
        raise C1Error(f"refusing to write packages into non-empty directory {out}")
    out.mkdir(parents=True, exist_ok=True)
    all_rows = list(tunnel_schedule["sessions"]) + list(normal_schedule["sessions"])
    by_sid: dict[str, dict[str, Any]] = {}
    for row in all_rows:
        sid = row["session_id"]
        if sid in by_sid:
            raise C1Error(f"duplicate session_id in schedule: {sid}")
        by_sid[sid] = row
    missing = sorted(set(by_sid) - set(features_by_sid))
    extra = sorted(set(features_by_sid) - set(by_sid))
    if missing or extra:
        raise C1Error(f"feature/schedule mismatch missing={missing[:5]} extra={extra[:5]}")
    for sid, frow in features_by_sid.items():
        validate_feature_row(frow)
        if frow["session_id"] != sid:
            raise C1Error("feature row session_id mismatch")

    dev_feature_rows: list[dict[str, Any]] = []
    blind_feature_rows: list[dict[str, Any]] = []
    custodian: dict[str, Any] = {}
    raw_dir = Path(raw_shape_dir) if raw_shape_dir else None
    dev_raw: dict[str, list[dict[str, Any]]] = {}
    blind_raw: dict[str, list[dict[str, Any]]] = {}
    counts = {"dev_normal_train": 0, "dev_normal_calibration": 0, "dev_tunnel_train": 0, "blind_normal_holdout": 0, "blind_tunnel_holdout": 0}
    train_group_map: dict[str, dict[str, str]] = {}

    for sid, meta in by_sid.items():
        split = meta["split"]
        frow = features_by_sid[sid]
        is_blind = split == "holdout"
        if is_blind:
            blind_feature_rows.append({k: frow[k] for k in ("session_id", "extractor_version", "feature_names_sha256", "features")})
            custodian[sid] = {k: meta[k] for k in ("kind", "candidate", "workload", "profile", "label", "round", "block", "split", "dev_group") if k in meta}
            if meta["kind"] == "normal":
                counts["blind_normal_holdout"] += 1
            else:
                counts["blind_tunnel_holdout"] += 1
            if raw_dir is not None:
                rp = raw_dir / f"{sid}.jsonl"
                if rp.exists():
                    rows = read_jsonl(rp)
                    blind_raw[sid] = rows
        else:
            if meta["kind"] == "tunnel" and split != "train":
                raise C1Error(f"tunnel row unexpected split {split}")
            if meta["kind"] == "normal" and split == "holdout":
                raise C1Error("normal holdout routed to dev")
            dev_feature_rows.append({
                "session_id": sid, "label": meta["label"], "split": split,
                "group_id": meta["dev_group"], "round": meta["round"],
                "extractor_version": frow["extractor_version"],
                "feature_names_sha256": frow["feature_names_sha256"],
                "features": frow["features"],
            })
            if meta["kind"] == "normal":
                counts["dev_normal_train" if split == "train" else "dev_normal_calibration"] += 1
            else:
                counts["dev_tunnel_train"] += 1
                gid = str(meta["dev_group"])
                cellmap = {"candidate": str(meta["candidate"]), "workload": str(meta["workload"])}
                if gid in train_group_map and train_group_map[gid] != cellmap:
                    raise C1Error(f"train group {gid} maps to multiple candidate/workload cells")
                train_group_map[gid] = cellmap
            if raw_dir is not None:
                rp = raw_dir / f"{sid}.jsonl"
                if rp.exists():
                    dev_raw[sid] = read_jsonl(rp)

    dev = out / "development-D"
    blind = out / "blind-B"
    cust = out / "custodian-only"
    for d in (dev, blind, cust):
        d.mkdir(parents=True, exist_ok=True)
    write_jsonl(dev / "features.jsonl", dev_feature_rows)
    write_jsonl(blind / "features.jsonl", blind_feature_rows)
    write_json(dev / "schema.json", {
        "description": "Development package D: normal train + calibration, tunnel train-half; labels are binary normal/tunnel; tunnel group_id is anonymized; no candidate mapping, no holdout content.",
        "feature_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256,
        "allowed_meta_keys": list(D_META_KEYS), "label_values": ["normal", "tunnel"],
    })
    write_json(blind / "schema.json", {
        "description": "Blind holdout package B: features and opaque session_id only; no normal/tunnel labels, no candidate map, no workload/round/split metadata.",
        "feature_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256,
        "allowed_keys": sorted(BLIND_ROW_KEYS),
    })
    if raw_dir is not None:
        for target_dir, dct in ((dev / "raw-shape", dev_raw), (blind / "raw-shape", blind_raw)):
            target_dir.mkdir(parents=True, exist_ok=True)
            for sid, rows in dct.items():
                write_jsonl(target_dir / f"{sid}.jsonl", rows)
    if any("label" not in row for row in dev_feature_rows):
        raise C1Error("dev package missing labels")
    # Check no candidate/workload mapping leaks into D.
    dev_leaks = non_blind_feature_leaks(dev_feature_rows)
    if dev_leaks:
        raise C1Error(f"development package metadata leak: {dev_leaks[:5]}")
    chk_dev = {"ok": len(dev_leaks) == 0, "violations": dev_leaks[:20], "feature_rows": len(dev_feature_rows), "raw_rows": 0}
    chk_blind = blind_check(blind_feature_rows, blind_raw if raw_dir is not None else None)
    if not chk_blind["ok"]:
        raise C1Error(f"blind package label-strip check failed: {chk_blind["violations"][:5]}")
    labels_payload = canonical_json({"run_id": tunnel_schedule.get("run_id"), "generated_at_utc": utc_now(), "labels": custodian, "train_group_map": train_group_map})
    sealed = _try_encrypt(labels_payload.encode("utf-8"), custodian_key_hex, require=encrypt)
    sealed["custodian_bundle_encrypted"] = bool(sealed.get("encrypted"))
    if not sealed.get("encrypted"):
        sealed["warning"] = "NON-GATE PREP ONLY: custodian labels are plaintext and must be held by custodian; gate requires encryption."
    write_json(cust / "holdout-labels.sealed.json", sealed)
    try:
        os.chmod(cust / "holdout-labels.sealed.json", 0o600)
    except OSError:
        pass
    manifest: dict[str, Any] = {
        "package_version": "c1-custody-v1", "created_at_utc": utc_now(),
        "gate_status": gate_status,
        "counts": counts,
        "label_strip_check": {"development": chk_dev, "blind": chk_blind, "ok": chk_dev["ok"] and chk_blind["ok"]},
        "custodian_bundle_encrypted": bool(sealed.get("encrypted")),
        "train_group_map_groups": len(train_group_map),
        "files": {},
    }
    for p in sorted(out.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(out)).replace(os.sep, "/")
            manifest["files"][rel] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    manifest["manifest_digest"] = sha256_text(canonical_json(manifest["files"]))
    write_json(out / "PACKAGE-MANIFEST.json", manifest)
    return manifest


def non_blind_feature_leaks(rows: list[dict[str, Any]]) -> list[str]:
    forbidden = {"candidate", "workload", "profile", "block", "run_id"}
    hits: list[str] = []
    for row in rows:
        if any(k in row for k in forbidden):
            hits.append(str(row.get("session_id")))
        if row.get("label") not in ("normal", "tunnel"):
            hits.append(f"bad label in {row.get("session_id")}")
        if set(row.keys()) - {"session_id", "label", "split", "group_id", "round", "extractor_version", "feature_names_sha256", "features"}:
            hits.append(f"unexpected D keys in {row.get("session_id")}")
    return hits
