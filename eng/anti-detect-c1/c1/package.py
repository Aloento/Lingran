"""Release-grade C1 gate corpus validation, custody packaging and red-team handoff.

Caller-supplied gate flags are never trusted: package status is derived from a
validated capture ledger + frozen schedules + manifest/approval SHA-256 + code and
artifact freeze, and still yields only C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM (never
a final verdict).  The custodian labels bundle is always Fernet-encrypted for gate
packages; keys are passed at runtime from C1_CUSTODIAN_KEY_HEX and never written.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from .common import (
    C1Error, CANDIDATES_PRIMARY, EVALUATION_PROFILE_STANDARD, FEATURE_VERSION, NORMAL_PROFILES, WORKLOADS,
    canonical_json, feature_window_us_for_workload, profile_alpha_grid, profile_minima, read_json, read_jsonl, sha256_file,
    sha256_text, utc_now, write_json, write_jsonl,
)
from .custody import (
    BLIND_FORBIDDEN_KEYS, BLIND_ROW_KEYS, D_META_KEYS, blind_check,
    build_packages, decrypt_custodian_bundle, non_blind_feature_leaks,
)
from .features import FEATURE_NAMES_SHA256, validate_feature_row
from .gate import (
    GATE_APPROVAL_DECISION, GATE_APPROVAL_SCHEMA, GATE_BPF_TEMPLATE, GATE_CANDIDATE_STATUS,
    GATE_CAPTURE_SCHEMA, GATE_CAPTURE_STATUS, GATE_DRAIN_S, GATE_EVALUATOR_CRITICAL_FILES,
    GATE_MANIFEST_SCHEMA, GATE_PACKAGE_STATUS, GATE_REQUIRED_CANDIDATES,
    GATE_REQUIRED_WORKLOADS, GATE_SESSION_SCHEMA, _parse_utc, _is_int, _is_num, _require,
    capture_status_for_profile, evaluation_profile, package_status_for_profile, _profile_notice,
    validate_gate_approval, validate_gate_manifest, verify_gate_artifacts,
    verify_gate_code_freeze,
)
from .schedule import schedule_minima_failures, _split_round_counts, _split_session_counts, _alloc_round_session_counts

GATE_PACKAGE_ATTESTATION_SCHEMA = "c1-release-gate-package-attestation-v1"
GATE_PACKAGE_MANIFEST_SCHEMA = "c1-release-gate-package-manifest-v1"
GATE_REDTEAM_HANDOFF_SCHEMA = "c1-release-gate-redteam-handoff-v1"
_SID_RE = re.compile(r"^sid-[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_NETNS_RE = re.compile(r"^[a-z0-9-]{2,15}$")


def _hash(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise C1Error(f"{where} must be a lowercase 64-hex SHA-256")
    return value


def _validate_schedules_against_manifest(man: dict[str, Any], t_sched: dict[str, Any], n_sched: dict[str, Any]) -> dict[str, Any]:
    """Validate stored schedules structurally without regenerating CSPRNG session IDs."""
    profile = evaluation_profile(man)
    tcfg = man["tunnel"]; ncfg = man["normal"]
    _require(t_sched.get("run_id") == man["run_id"] and n_sched.get("run_id") == man["run_id"], "schedule run_id mismatch")
    _require(t_sched.get("candidates") == list(GATE_REQUIRED_CANDIDATES), "tunnel schedule candidates mismatch")
    _require(t_sched.get("workloads") == list(GATE_REQUIRED_WORKLOADS), "tunnel schedule workloads mismatch")
    _require(t_sched.get("rounds") == int(tcfg["rounds"]) and t_sched.get("per_cell_per_round") == int(tcfg["per_cell_per_round"]), "tunnel schedule params mismatch manifest")
    _require(t_sched.get("seed") == int(tcfg["seed"]), "tunnel schedule seed mismatch manifest")
    _require(n_sched.get("total") == int(ncfg["total"]) and n_sched.get("rounds") == int(ncfg["rounds"]), "normal schedule total/rounds mismatch manifest")
    _require(n_sched.get("profiles") == list(NORMAL_PROFILES), "normal schedule profiles mismatch")
    _require(n_sched.get("seed") == int(ncfg["seed"]) + 17, "normal schedule seed mismatch manifest (+17)")
    trows = t_sched.get("sessions"); nrows = n_sched.get("sessions")
    _require(isinstance(trows, list) and isinstance(nrows, list), "schedule sessions must be lists")
    per = int(tcfg["per_cell_per_round"]); rounds = int(tcfg["rounds"])
    _require(len(trows) == len(GATE_REQUIRED_CANDIDATES) * len(GATE_REQUIRED_WORKLOADS) * rounds * per,
             f"tunnel schedule row count {len(trows)} unexpected")
    _require(len(nrows) == int(ncfg["total"]), "normal schedule row count mismatch")
    all_sids: set[str] = set()
    tunnel_groups: dict[tuple[str, str], str] = {}
    cell_counts: dict[tuple[str, str, str], int] = defaultdict(int)
    block_counts: dict[tuple[str, str, int, str], int] = defaultdict(int)
    orders: set[int] = set()
    for row in trows:
        _require(isinstance(row, dict) and row.get("kind") == "tunnel" and row.get("label") == "tunnel", "tunnel schedule row kind/label invalid")
        sid = row.get("session_id")
        _require(isinstance(sid, str) and bool(_SID_RE.fullmatch(sid)) and sid not in all_sids, "tunnel session_id must be unique opaque CSPRNG sid")
        all_sids.add(sid)
        cand, w, split = row.get("candidate"), row.get("workload"), row.get("split")
        _require(cand in GATE_REQUIRED_CANDIDATES and w in GATE_REQUIRED_WORKLOADS and split in ("train", "holdout"), "tunnel row candidate/workload/split invalid")
        _require(row.get("profile") is None and row.get("run_id") == man["run_id"], "tunnel row profile/run_id invalid")
        r = row.get("round")
        _require(_is_int(r) and 0 <= r < rounds, "tunnel row round invalid")
        _require(_is_int(row.get("order_in_block")) and row["order_in_block"] not in orders, "tunnel order_in_block duplicate/invalid")
        orders.add(int(row["order_in_block"]))
        cell_counts[(cand, w, split)] += 1
        block_counts[(cand, w, r, split)] += 1
        grp = row.get("dev_group")
        _require(isinstance(grp, str) and grp.startswith("TG-"), "tunnel row dev_group invalid")
        if (cand, w) in tunnel_groups:
            _require(tunnel_groups[(cand, w)] == grp, "tunnel cell must use exactly one anonymous train group")
        else:
            tunnel_groups[(cand, w)] = grp
        _require(row.get("capture_seed") == int(tcfg["seed"]), "tunnel capture_seed mismatch")
    _require(orders == set(range(len(trows))), "tunnel order_in_block must be 0..N-1")
    _require([int(r["order_in_block"]) for r in trows] == list(range(len(trows))), "tunnel schedule rows must be stored in canonical order_in_block order")
    for cand in GATE_REQUIRED_CANDIDATES:
        for w in GATE_REQUIRED_WORKLOADS:
            for split in ("train", "holdout"):
                _require(cell_counts[(cand, w, split)] == rounds * per // 2, f"tunnel cell count mismatch {cand}/{w}/{split}")
            for r in range(rounds):
                _require(block_counts[(cand, w, r, "train")] == per // 2 and block_counts[(cand, w, r, "holdout")] == per // 2,
                         f"tunnel block split not half/half {cand}/{w}/round {r}")
    _require(len(set(tunnel_groups.values())) == len(tunnel_groups), "tunnel train groups must be distinct per cell")
    _require(t_sched.get("counts") == {
        c: {w: {"train": cell_counts[(c, w, "train")], "holdout": cell_counts[(c, w, "holdout")]} for w in GATE_REQUIRED_WORKLOADS}
        for c in GATE_REQUIRED_CANDIDATES}, "tunnel schedule counts table inconsistent with rows")
    normal_groups: dict[str, str] = {}
    exp_round_counts = _split_round_counts(rounds, (0.60, 0.20, 0.20))
    _require(n_sched.get("round_counts") == exp_round_counts, "normal schedule round_counts differ from frozen 60/20/20 whole-round allocation")
    exp_split_rounds: dict[str, list[int]] = {}
    cursor = 0
    for split in ("train", "calibration", "holdout"):
        k = exp_round_counts[split]
        exp_split_rounds[split] = list(range(cursor, cursor + k)); cursor += k
    _require(n_sched.get("split_rounds") == exp_split_rounds, "normal split_rounds must be chronological whole-round blocks")
    profile_split_counts: dict[tuple[str, str], int] = defaultdict(int)
    profile_round_split_counts: dict[tuple[str, int, str], int] = defaultdict(int)
    profile_counts: dict[str, dict[str, int]] = {p: {"train": 0, "calibration": 0, "holdout": 0} for p in NORMAL_PROFILES}
    for row in nrows:
        _require(isinstance(row, dict) and row.get("kind") == "normal" and row.get("label") == "normal", "normal schedule row kind/label invalid")
        sid = row.get("session_id")
        _require(isinstance(sid, str) and bool(_SID_RE.fullmatch(sid)) and sid not in all_sids, "normal session_id must be unique opaque CSPRNG sid")
        all_sids.add(sid)
        p, split = row.get("profile"), row.get("split")
        _require(p in NORMAL_PROFILES and split in ("train", "calibration", "holdout"), "normal row profile/split invalid")
        _require(row.get("candidate") is None and row.get("workload") is None and row.get("run_id") == man["run_id"], "normal row null fields/run_id invalid")
        r = row.get("round")
        _require(_is_int(r) and 0 <= r < rounds and split in exp_split_rounds and r in exp_split_rounds[split], "normal row round/split mismatch chronological split blocks")
        _require(row.get("capture_seed") == int(ncfg["seed"]), "normal capture_seed mismatch")
        grp = row.get("dev_group")
        _require(isinstance(grp, str) and grp.startswith("NG-"), "normal row dev_group invalid")
        if p in normal_groups:
            _require(normal_groups[p] == grp, "normal profile must use one anonymous group")
        else:
            normal_groups[p] = grp
        profile_split_counts[(p, split)] += 1
        profile_round_split_counts[(p, r, split)] += 1
        profile_counts[p][split] += 1
    _require([int(r.get("order_in_block", -1)) for r in nrows] == list(range(len(nrows))), "normal schedule rows must be stored in canonical order_in_block order")
    _require([int(r["round"]) for r in nrows] == sorted(int(r["round"]) for r in nrows), "normal schedule rounds must be chronological")
    _require(n_sched.get("counts") == profile_counts, "normal schedule counts table inconsistent with rows")
    for p in NORMAL_PROFILES:
        n_p = int(ncfg["total"]) // len(NORMAL_PROFILES) + (1 if NORMAL_PROFILES.index(p) < int(ncfg["total"]) % len(NORMAL_PROFILES) else 0)
        expected = _split_session_counts(n_p, exp_round_counts, rounds)
        for split in ("train", "calibration", "holdout"):
            _require(profile_split_counts[(p, split)] == expected[split], f"normal split counts mismatch {p}/{split}: {profile_split_counts[(p, split)]} != {expected[split]}")
            alloc = _alloc_round_session_counts(expected[split], exp_split_rounds[split])
            for r, cnt in alloc.items():
                _require(profile_round_split_counts[(p, r, split)] == cnt, f"normal round allocation mismatch {p}/r{r}/{split}")
    min_fail = schedule_minima_failures(trows, nrows, target=False, profile=profile)
    _require(not min_fail, f"frozen schedules fail {profile} minima: {'; '.join(min_fail[:5])}")
    target_fail = schedule_minima_failures(trows, nrows, target=True, profile=profile)
    tier = "target" if not target_fail else "minimum"
    return {"ok": True, "corpus_tier": tier, "target_failures": target_fail,
            "tunnel_train_groups": tunnel_groups, "normal_groups": normal_groups,
            "counts": {"tunnel": len(trows), "normal": len(nrows)}}


def validate_gate_capture(man: dict[str, Any], manifest_path: Path | str, approval_path: Path | str,
                          capture_dir: Path | str, code_root: Path | str, deploy_root: Path | str | None = None,
                          check_code: bool = True, check_artifacts: bool = True,
                          load_features: bool = False) -> dict[str, Any]:
    """Fail-closed validation of a captured release-gate candidate corpus."""
    mp = Path(manifest_path); cap = Path(capture_dir)
    profile = evaluation_profile(man)
    expected_capture_status = capture_status_for_profile(profile)
    manifest_sha = sha256_file(mp); approval_sha = sha256_file(approval_path)
    approval = read_json(approval_path)
    validate_gate_approval(man, manifest_sha, approval, check_now=False)
    code_info = verify_gate_code_freeze(man, code_root) if check_code else {"ok": "unchecked"}
    if check_artifacts:
        _require(deploy_root is not None, "deploy_root required for artifact verification")
        art_info = verify_gate_artifacts(man, deploy_root)
    else:
        art_info = {"ok": "unchecked"}
    summary_path = cap / "capture-summary.json"; ledger_path = cap / "capture-ledger.json"
    _require(summary_path.is_file() and ledger_path.is_file(), "capture-summary.json/capture-ledger.json missing")
    summary = read_json(summary_path); ledger = read_json(ledger_path)
    _require(summary.get("schema") == GATE_CAPTURE_SCHEMA and summary.get("gate_status") == expected_capture_status, "capture-summary schema/status invalid for manifest evaluation_profile")
    _require(summary.get("evaluation_profile", EVALUATION_PROFILE_STANDARD) == profile, "capture-summary evaluation_profile differs from manifest")
    _require(summary.get("final") is True, "capture summary is not final/complete")
    _require(summary.get("run_id") == man["run_id"] and summary.get("manifest_sha256") == manifest_sha and summary.get("approval_sha256") == approval_sha,
             "capture summary manifest/approval/run mismatch")
    _require(summary.get("capture_ledger_sha256") == sha256_file(ledger_path), "capture ledger hash mismatch")
    load_sum = summary.get("host_load") or {}
    _require(load_sum.get("anomaly_detected") is False and not load_sum.get("anomalies"), "host-load anomalies present; capture is not gate-valid")
    started = _parse_utc(summary.get("started_at_utc"), "capture started_at_utc")
    ended = _parse_utc(summary.get("ended_at_utc"), "capture ended_at_utc")
    _require(ended >= started and started > _parse_utc(approval["granted_at_utc"], "approval.granted_at_utc"), "capture timestamps precede approval or are invalid")
    win = approval["granted_window_utc"]
    ws = _parse_utc(win["start"], "granted window start"); we = _parse_utc(win["end"], "granted window end")
    _require(ws <= started and ended <= we, "capture timestamps fall outside granted window")
    _require(ledger.get("schema") == GATE_CAPTURE_SCHEMA + "-ledger" and ledger.get("gate_status") == expected_capture_status, "capture-ledger schema/status invalid for manifest evaluation_profile")
    _require(ledger.get("evaluation_profile", EVALUATION_PROFILE_STANDARD) == profile, "capture-ledger evaluation_profile differs from manifest")
    _require(ledger.get("manifest_sha256") == manifest_sha and ledger.get("approval_sha256") == approval_sha and ledger.get("run_id") == man["run_id"], "capture ledger manifest/approval/run mismatch")
    t_sched_path = cap / "schedules" / "tunnel-schedule.json"; n_sched_path = cap / "schedules" / "normal-schedule.json"
    _require(t_sched_path.is_file() and n_sched_path.is_file(), "capture schedules missing")
    _require(ledger.get("tunnel_schedule_sha256") == sha256_file(t_sched_path), "tunnel schedule hash differs from ledger")
    _require(ledger.get("normal_schedule_sha256") == sha256_file(n_sched_path), "normal schedule hash differs from ledger")
    t_sched = read_json(t_sched_path); n_sched = read_json(n_sched_path)
    sched_info = _validate_schedules_against_manifest(man, t_sched, n_sched)
    rows_by_sid: dict[str, dict[str, Any]] = {}
    for row in list(t_sched["sessions"]) + list(n_sched["sessions"]):
        rows_by_sid[row["session_id"]] = row
    entries = ledger.get("sessions")
    _require(isinstance(entries, list) and len(entries) == len(rows_by_sid), f"capture ledger session count {len(entries) if isinstance(entries, list) else None} != schedule {len(rows_by_sid)}")
    by_sid: dict[str, dict[str, Any]] = {}
    for ent in entries:
        _require(isinstance(ent, dict) and ent.get("schema") == GATE_SESSION_SCHEMA and ent.get("gate_status") == expected_capture_status, "capture ledger session schema/status invalid for manifest evaluation_profile")
        _require(ent.get("evaluation_profile", EVALUATION_PROFILE_STANDARD) == profile, "capture ledger session evaluation_profile differs from manifest")
        sid = ent.get("session_id")
        _require(sid in rows_by_sid and sid not in by_sid, "capture ledger unknown/duplicate session_id")
        row = rows_by_sid[sid]
        for k in ("kind", "label", "candidate", "workload", "profile", "round", "split", "dev_group", "order_in_block", "capture_seed"):
            _require(ent.get(k) == row.get(k), f"capture ledger session {sid} field {k} differs from frozen schedule")
        _require(ent.get("run_id") == man["run_id"], "capture ledger session run_id mismatch")
        _require(ent.get("ok") is True and ent.get("failure_class") is None and ent.get("errors") == [], f"session {sid} not ok: {ent.get('errors')}")
        w = ent.get("worker") or {}
        _require(w.get("completed") is True and w.get("integrity_ok") is True and w.get("timed_out") is False and w.get("errors") == [] and w.get("worker_rc") == 0 and w.get("worker_timed_out") is False,
                 f"session {sid} worker integrity invalid")
        topo = ent.get("topology") or {}; cfg = man["capture"]
        _require(topo.get("isolation") == "per_session_netns" and topo.get("vantage") == "client_edge_macvlan", f"session {sid} isolation/vantage invalid")
        _require(topo.get("peer_host") == man["path"]["peer_host"] and topo.get("uplink") == man["platform"]["ns_uplink"]
                 and topo.get("prefix_len") == int(man["platform"]["prefix_len"]), f"session {sid} topology differs from manifest")
        _require(topo.get("client_ip") in man["platform"]["ipv4_pool"], f"session {sid} client_ip not in frozen pool")
        ns = topo.get("ns")
        _require(isinstance(ns, str) and bool(_NETNS_RE.fullmatch(ns)), f"session {sid} invalid netns name")
        _require(ent.get("bpf_filter") == GATE_BPF_TEMPLATE.format(client_ip=topo.get("client_ip"), peer_host=man["path"]["peer_host"]), f"session {sid} bpf filter mismatch")
        capinfo = ent.get("capture") or {}
        _require(capinfo.get("snaplen") == 96 and capinfo.get("buffer_kib") == int(cfg["buffer_kib"]) and capinfo.get("post_worker_drain_s") == GATE_DRAIN_S, f"session {sid} capture settings invalid")
        _require(capinfo.get("packets_dropped_by_kernel") == 0, f"session {sid} kernel drops != 0")
        _require(capinfo.get("attribution_ok") is True and capinfo.get("packets_matched", 0) > 0 and capinfo.get("packets_skipped") == 0
                 and capinfo.get("non_ip_packets") == 0 and capinfo.get("ip_mismatched_packets") == 0 and capinfo.get("raw_records") == capinfo.get("packets_matched"),
                 f"session {sid} pcap attribution invalid")
        _require(isinstance(capinfo.get("captured_equals_received_minus_dropped"), bool), f"session {sid} missing tail-gap diagnostic")
        _require(capinfo.get("pcap_retained") is False and capinfo.get("pcap_bytes", 0) > 0, f"session {sid} pcap retention/size invalid")
        _require(bool(_HEX64.fullmatch(str(capinfo.get("pcap_sha256", "")))) and bool(_HEX64.fullmatch(str(capinfo.get("raw_sha256", "")))), f"session {sid} missing pcap/raw hashes")
        _require(capinfo.get("tcpdump_exit_code") == 0, f"session {sid} tcpdump exit code invalid")
        expected_window = feature_window_us_for_workload(row["workload"]) if row["kind"] == "tunnel" else int(round(float(man["normal"]["observation_s"]) * 1_000_000))
        _require(ent.get("feature_window_us") == expected_window, f"session {sid} feature window differs from frozen workload definition")
        _hash(ent.get("feature_row_sha256"), f"session {sid} feature_row_sha256")
        if row["kind"] == "tunnel":
            _require(ent.get("candidate_fresh_process") is True, f"session {sid} did not record a fresh candidate process")
        else:
            _require(ent.get("candidate_fresh_process") is None, f"session {sid} normal row should not claim candidate process")
        _parse_utc(ent.get("started_at_utc"), f"session {sid} started_at_utc"); _parse_utc(ent.get("ended_at_utc"), f"session {sid} ended_at_utc")
        sf = cap / str(ent.get("session_file", "")); ff = cap / str(ent.get("feature_file", ""))
        _require(ent.get("session_file") and sf.is_file() and sha256_file(sf) == ent.get("session_file_sha256"), f"session {sid} session file hash mismatch/missing")
        _require(ent.get("feature_file") and ff.is_file() and sha256_file(ff) == ent.get("feature_file_sha256"), f"session {sid} feature file hash mismatch/missing")
        disk_rec = read_json(sf)
        expected_rec = {k: v for k, v in ent.items() if k not in ("block_id", "block_attempt", "session_file", "session_file_sha256", "feature_file", "feature_file_sha256")}
        _require(canonical_json(disk_rec) == canonical_json(expected_rec), f"session {sid} ledger entry differs from session file")
        frow_file = read_json(ff)
        _require(sha256_text(canonical_json(frow_file) + "\n") == ent["feature_row_sha256"], f"session {sid} feature file row hash mismatch")
        _require(frow_file.get("session_id") == sid, f"session {sid} feature file session_id mismatch")
        by_sid[sid] = ent
    # Network namespace uniqueness and per-round normal IP uniqueness.
    _require(len({e["topology"]["ns"] for e in entries}) == len(entries), "netns names must be unique per session")
    # Concurrent normal sessions must never share a client IP/namespace. Session timestamps
    # are second-resolution; normal sessions last 30 s, so strict interval overlap is safe
    # and sequential reuse at a touching boundary is allowed.
    normal_by_ip: dict[tuple[int, str], list[tuple[Any, Any, str]]] = defaultdict(list)
    for e in entries:
        if e["kind"] == "normal":
            normal_by_ip[(int(e["round"]), e["topology"]["client_ip"])].append(
                (_parse_utc(e["started_at_utc"], "started"), _parse_utc(e["ended_at_utc"], "ended"), e["session_id"]))
    for key, intervals in normal_by_ip.items():
        intervals.sort(key=lambda x: x[0])
        for i in range(1, len(intervals)):
            _require(intervals[i][0] >= intervals[i - 1][1], f"normal round {key[0]} reused client IP {key[1]} while another session was active")
    # Features file streaming validation.
    fpath = cap / "features" / "all.jsonl"
    _require(fpath.is_file(), "features/all.jsonl missing")
    _require(summary.get("features_sha256") == sha256_file(fpath), "features file hash differs from capture summary")
    _require(summary.get("features_rows") == len(rows_by_sid), "capture summary feature row count mismatch")
    seen: set[str] = set()
    loaded: list[dict[str, Any]] = [] if load_features else None
    allowed = {"session_id", "extractor_version", "feature_names_sha256", "features"}
    with open(fpath, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise C1Error(f"features line {lineno}: invalid JSON: {exc}") from exc
            _require(isinstance(row, dict) and set(row.keys()) == allowed, f"features line {lineno}: keys invalid")
            validate_feature_row(row)
            sid = row["session_id"]
            _require(sid in by_sid and sid not in seen, f"features line {lineno}: unknown/duplicate session_id {sid}")
            _require(sha256_text(canonical_json(row) + "\n") == by_sid[sid]["feature_row_sha256"], f"features line {lineno}: hash differs from ledger {sid}")
            seen.add(sid)
            if loaded is not None:
                loaded.append(row)
    _require(seen == set(rows_by_sid), "features file does not cover the frozen schedule")
    tail_total = 0; captured_mismatch = 0
    for e in entries:
        c = e["capture"]
        if not c["captured_equals_received_minus_dropped"]:
            captured_mismatch += 1
            if isinstance(c.get("packets_received_by_filter"), int) and isinstance(c.get("packets_captured"), int) and isinstance(c.get("packets_dropped_by_kernel"), int):
                tail_total += max(0, c["packets_received_by_filter"] - c["packets_dropped_by_kernel"] - c["packets_captured"])
    result = {
        "ok": True, "manifest_sha256": manifest_sha, "approval_sha256": approval_sha,
        "evaluation_profile": profile, "profile_notice": _profile_notice(profile),
        "capture_summary_sha256": sha256_file(summary_path), "capture_ledger_sha256": sha256_file(ledger_path),
        "features_sha256": sha256_file(fpath), "tunnel_schedule_sha256": sha256_file(t_sched_path),
        "normal_schedule_sha256": sha256_file(n_sched_path), "code_freeze": code_info, "artifacts": art_info,
        "summary": summary, "schedules": sched_info, "sessions": len(entries),
        "tail_gap": {"sessions_with_captured_ne_received_minus_dropped": captured_mismatch,
                     "packets_tail_gap_lower_bound": tail_total, "gate_condition": False},
        "approved_window_utc": {"start": win["start"], "end": win["end"]},
        "corpus_tier": sched_info["corpus_tier"], "target_failures": sched_info["target_failures"],
        "host_load_anomalies": 0,
    }
    if loaded is not None:
        result["feature_rows"] = loaded
    return result


def _validate_custody_package_files(out: Path, expected_holdout_sids: set[str], expected_dev_sids: set[str],
                                    ledger_by_sid: dict[str, dict[str, Any]], custodian_key_hex: str | None) -> dict[str, Any]:
    dev_rows = read_jsonl(out / "development-D" / "features.jsonl")
    blind_rows = read_jsonl(out / "blind-B" / "features.jsonl")
    dev_ids = [r.get("session_id") for r in dev_rows]; blind_ids = [r.get("session_id") for r in blind_rows]
    _require(len(set(dev_ids)) == len(dev_ids) and len(set(blind_ids)) == len(blind_ids), "duplicate session_id in D/B packages")
    _require(set(dev_ids) == expected_dev_sids and set(blind_ids) == expected_holdout_sids, "D/B package session sets differ from capture ledger splits")
    _require(not (set(dev_ids) & set(blind_ids)), "D and B packages overlap")
    for r in dev_rows:
        _require(set(r.keys()) == {"session_id", "label", "split", "group_id", "round", "extractor_version", "feature_names_sha256", "features"}, "D row keys invalid")
        frow = {k: r[k] for k in ("session_id", "extractor_version", "feature_names_sha256", "features")}
        validate_feature_row(frow)
        _require(r["split"] in ("train", "calibration") and r["label"] in ("normal", "tunnel"), "D row split/label invalid")
    _require(not non_blind_feature_leaks(dev_rows), "D package metadata leak detected")
    chk_blind = blind_check(blind_rows)
    _require(chk_blind["ok"], f"blind package label-strip check failed: {chk_blind['violations'][:5]}")
    sealed = read_json(out / "custodian-only" / "holdout-labels.sealed.json")
    _require(sealed.get("encrypted") is True and sealed.get("scheme") == "fernet" and sealed.get("custodian_bundle_encrypted") is True, "gate package custodian bundle is not Fernet-encrypted")
    _require("token" in sealed and isinstance(sealed["token"], str) and sealed["token"], "custodian sealed token missing")
    _require("data" not in sealed and "labels" not in sealed, "custodian bundle exposes plaintext labels")
    if custodian_key_hex:
        payload = decrypt_custodian_bundle(sealed, custodian_key_hex)
        labels = payload.get("labels") or {}
        _require(set(labels.keys()) == expected_holdout_sids, "decrypted custodian labels IDs differ from blind holdout")
        for sid in expected_holdout_sids:
            ent = ledger_by_sid[sid]; lab = labels[sid]
            for k in ("kind", "label", "split", "round", "candidate", "workload", "profile"):
                src = ent
                _require(lab.get(k) == src.get(k), f"custodian label mismatch for {sid}.{k}")
        train_groups: dict[str, dict[str, str]] = {}
        for ent in ledger_by_sid.values():
            if ent["kind"] == "tunnel" and ent["split"] == "train":
                gid = ent["dev_group"]; cell = {"candidate": ent["candidate"], "workload": ent["workload"]}
                if gid in train_groups:
                    _require(train_groups[gid] == cell, "train group maps to multiple cells")
                else:
                    train_groups[gid] = cell
        _require(payload.get("train_group_map") == train_groups, "custodian train_group_map differs from capture ledger")
        _require({r["group_id"] for r in dev_rows if r["label"] == "tunnel"} == set(train_groups), "D tunnel train groups differ from custodian map")
    return {"d_rows": len(dev_rows), "blind_rows": len(blind_rows), "blind_check": chk_blind, "custodian_encrypted": True,
            "custodian_decrypted_checked": bool(custodian_key_hex)}


def build_gate_packages(manifest_path: Path | str, approval_path: Path | str, capture_dir: Path | str,
                        out_dir: Path | str, code_root: Path | str, custodian_key_hex: str,
                        deploy_root: Path | str | None = None) -> dict[str, Any]:
    """Validate the captured corpus and write encrypted D/B/custodian gate packages."""
    _require(isinstance(custodian_key_hex, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", custodian_key_hex)),
             "custodian key must be a 32-byte hex string supplied at runtime (never stored)")
    mp = Path(manifest_path)
    man = validate_gate_manifest(read_json(mp)); man.pop("_validated_projection", None)
    cap = Path(capture_dir)
    validation = validate_gate_capture(man, mp, approval_path, cap, code_root, deploy_root=deploy_root, load_features=True)
    rows = validation.pop("feature_rows")
    t_sched = read_json(cap / "schedules" / "tunnel-schedule.json")
    n_sched = read_json(cap / "schedules" / "normal-schedule.json")
    ledger = read_json(cap / "capture-ledger.json")
    entries = ledger["sessions"]
    features_by_sid = {r["session_id"]: r for r in rows}
    _require(len(features_by_sid) == len(rows), "duplicate feature rows during package build")
    out = Path(out_dir)
    if out.exists() and any(out.iterdir()):
        raise C1Error(f"refusing to write gate packages into non-empty directory {out}")
    profile = evaluation_profile(man)
    package_status = package_status_for_profile(profile)
    custody_manifest = build_packages(out, t_sched, n_sched, features_by_sid, raw_shape_dir=None,
                                      encrypt=True, custodian_key_hex=custodian_key_hex,
                                      gate_status=package_status)
    _require(custody_manifest.get("custodian_bundle_encrypted") is True, "custody package did not encrypt labels")
    _require(custody_manifest.get("label_strip_check", {}).get("ok") is True, "custody label strip check failed")
    ledger_by_sid = {e["session_id"]: e for e in entries}
    holdout = {e["session_id"] for e in entries if e["split"] == "holdout"}
    devids = {e["session_id"] for e in entries if e["split"] != "holdout"}
    custody_check = _validate_custody_package_files(out, holdout, devids, ledger_by_sid, custodian_key_hex)
    minima = profile_minima(profile)
    attestation = {
        "schema": GATE_PACKAGE_ATTESTATION_SCHEMA, "gate_status": package_status,
        "evaluation_profile": profile, "profile_notice": _profile_notice(profile),
        "verdict": "NOT_A_VERDICT_AWAIT_PRIMARY_EVALUATION_AND_INDEPENDENT_R1_R2",
        "created_at_utc": utc_now(), "run_id": man["run_id"],
        "manifest_sha256": validation["manifest_sha256"], "approval_sha256": validation["approval_sha256"],
        "capture_summary_sha256": validation["capture_summary_sha256"],
        "capture_ledger_sha256": validation["capture_ledger_sha256"],
        "features_sha256": validation["features_sha256"],
        "tunnel_schedule_sha256": validation["tunnel_schedule_sha256"],
        "normal_schedule_sha256": validation["normal_schedule_sha256"],
        "corpus_tier": validation["corpus_tier"], "target_failures": validation["target_failures"],
        "counts": {"sessions": validation["sessions"], "custody": custody_manifest["counts"]},
        "tail_gap": validation["tail_gap"], "host_load_anomalies": 0,
        "code_freeze": validation["code_freeze"], "artifacts": validation["artifacts"],
        "custody_manifest_digest": custody_manifest["manifest_digest"],
        "custody_package_check": custody_check,
        "feature_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256,
        "approved_window_utc": validation["approved_window_utc"],
        "release_requirements": {"min_normal_total": int(minima["normal_total"]), "min_normal_holdout": int(minima["normal_holdout"]),
                                 "min_normal_calibration": int(minima["normal_calibration"]), "min_tunnel_holdout_per_cell": int(minima["tunnel_per_cell"]),
                                 "min_tunnel_train_per_cell": int(minima["tunnel_per_cell"]), "calibration_alpha_grid": list(profile_alpha_grid(profile)),
                                 "primary_model": "lightgbm frozen spec",
                                 "r1_reproduction": True, "r2_independent_blind": True, "bootstrap_replicates_min": 10000},
    }
    att_path = out / "GATE-PACKAGE-ATTESTATION.json"
    write_json(att_path, attestation)
    files = {}
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.name != "GATE-PACKAGE-MANIFEST.json":
            rel = p.relative_to(out).as_posix()
            files[rel] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    release_manifest = {
        "schema": GATE_PACKAGE_MANIFEST_SCHEMA, "gate_status": package_status,
        "evaluation_profile": profile, "profile_notice": _profile_notice(profile),
        "created_at_utc": utc_now(), "run_id": man["run_id"], "manifest_sha256": validation["manifest_sha256"],
        "approval_sha256": validation["approval_sha256"], "files": files,
        "file_table_sha256": sha256_text(canonical_json(files)),
        "custody_manifest_sha256": sha256_file(out / "PACKAGE-MANIFEST.json"),
        "attestation_sha256": sha256_file(att_path),
    }
    write_json(out / "GATE-PACKAGE-MANIFEST.json", release_manifest)
    return release_manifest


def verify_gate_package(package_dir: Path | str, manifest_path: Path | str, approval_path: Path | str,
                        code_root: Path | str, deploy_root: Path | str | None = None,
                        capture_dir: Path | str | None = None, custodian_key_hex: str | None = None) -> dict[str, Any]:
    """Independently verify package file hashes, custody privacy and capture binding."""
    pkg = Path(package_dir); mp = Path(manifest_path)
    man = validate_gate_manifest(read_json(mp)); man.pop("_validated_projection", None)
    profile = evaluation_profile(man)
    expected_package_status = package_status_for_profile(profile)
    manifest_sha = sha256_file(mp); approval_sha = sha256_file(approval_path)
    approval = read_json(approval_path)
    validate_gate_approval(man, manifest_sha, approval, check_now=False)
    code_info = verify_gate_code_freeze(man, code_root)
    art_info = verify_gate_artifacts(man, deploy_root) if deploy_root else {"ok": "unchecked"}
    rel_path = pkg / "GATE-PACKAGE-MANIFEST.json"
    _require(rel_path.is_file(), "GATE-PACKAGE-MANIFEST.json missing")
    rel = read_json(rel_path)
    _require(rel.get("schema") == GATE_PACKAGE_MANIFEST_SCHEMA and rel.get("gate_status") == expected_package_status, "package manifest schema/status invalid for manifest evaluation_profile")
    _require(rel.get("evaluation_profile", EVALUATION_PROFILE_STANDARD) == profile, "package manifest evaluation_profile differs from manifest")
    _require(rel.get("manifest_sha256") == manifest_sha and rel.get("approval_sha256") == approval_sha and rel.get("run_id") == man["run_id"], "package manifest binding mismatch")
    files = rel.get("files") or {}
    _require(files and rel.get("file_table_sha256") == sha256_text(canonical_json(files)), "package file table digest mismatch")
    actual = {p.relative_to(pkg).as_posix(): p for p in pkg.rglob("*") if p.is_file() and p.name != "GATE-PACKAGE-MANIFEST.json"}
    _require(set(actual) == set(files), f"package file set differs: extra={sorted(set(actual)-set(files))[:5]} missing={sorted(set(files)-set(actual))[:5]}")
    for relp, ent in files.items():
        p = actual[relp]
        _require(p.stat().st_size == ent.get("bytes") and sha256_file(p) == ent.get("sha256"), f"package file hash/size mismatch: {relp}")
    _require(sha256_file(pkg / "PACKAGE-MANIFEST.json") == rel.get("custody_manifest_sha256"), "custody PACKAGE-MANIFEST hash mismatch")
    _require(sha256_file(pkg / "GATE-PACKAGE-ATTESTATION.json") == rel.get("attestation_sha256"), "attestation hash mismatch")
    att = read_json(pkg / "GATE-PACKAGE-ATTESTATION.json")
    _require(att.get("schema") == GATE_PACKAGE_ATTESTATION_SCHEMA and att.get("gate_status") == expected_package_status, "attestation schema/status invalid for manifest evaluation_profile")
    _require(att.get("evaluation_profile", EVALUATION_PROFILE_STANDARD) == profile, "attestation evaluation_profile differs from manifest")
    _require(att.get("manifest_sha256") == manifest_sha and att.get("approval_sha256") == approval_sha, "attestation manifest/approval binding mismatch")
    custody = read_json(pkg / "PACKAGE-MANIFEST.json")
    _require(custody.get("gate_status") == expected_package_status and custody.get("custodian_bundle_encrypted") is True and custody.get("label_strip_check", {}).get("ok") is True, "custody manifest gate/encryption/label-strip invalid for manifest evaluation_profile")
    _require(custody.get("manifest_digest") == sha256_text(canonical_json(custody.get("files", {}))), "custody manifest digest mismatch")
    for relp, ent in custody.get("files", {}).items():
        p = pkg / relp
        _require(p.is_file() and p.stat().st_size == ent.get("bytes") and sha256_file(p) == ent.get("sha256"), f"custody file hash/size mismatch: {relp}")
    capture_reverified = False
    ledger_for_check: dict[str, dict[str, Any]] | None = None
    if capture_dir is not None:
        val = validate_gate_capture(man, mp, approval_path, capture_dir, code_root, deploy_root=deploy_root, check_artifacts=deploy_root is not None)
        for k in ("capture_summary_sha256", "capture_ledger_sha256", "features_sha256", "tunnel_schedule_sha256", "normal_schedule_sha256"):
            _require(att.get(k) == val[k], f"attestation {k} differs from re-validated capture")
        _require(att.get("corpus_tier") == val["corpus_tier"] and att.get("tail_gap") == val["tail_gap"], "attestation corpus metadata differs from capture")
        ledger = read_json(Path(capture_dir) / "capture-ledger.json")
        ledger_for_check = {e["session_id"]: e for e in ledger["sessions"]}
        capture_reverified = True
    # Without the capture directory, ledger metadata is unavailable; verify privacy/hashes only
    # and require the caller to pass capture_dir for full custody-label binding.
    holdout_ids_expected = None; dev_ids_expected = None
    if ledger_for_check is not None:
        holdout_ids_expected = {sid for sid, e in ledger_for_check.items() if e["split"] == "holdout"}
        dev_ids_expected = {sid for sid, e in ledger_for_check.items() if e["split"] != "holdout"}
        ledger_source = ledger_for_check
    else:
        dev_rows_tmp = read_jsonl(pkg / "development-D" / "features.jsonl")
        blind_rows_tmp = read_jsonl(pkg / "blind-B" / "features.jsonl")
        dev_ids_expected = {r.get("session_id") for r in dev_rows_tmp}
        holdout_ids_expected = {r.get("session_id") for r in blind_rows_tmp}
        # Build minimal metadata map from package rows; full candidate/workload binding requires capture_dir.
        ledger_source = {r["session_id"]: {"session_id": r["session_id"], "split": r["split"]} for r in dev_rows_tmp}
        for r in blind_rows_tmp:
            ledger_source[r["session_id"]] = {"session_id": r["session_id"], "split": "holdout"}
    ## If capture was revalidated, cross-check blind/dev counts; otherwise still validate privacy and structure.
    if ledger_for_check is not None:
        custody_check = _validate_custody_package_files(pkg, holdout_ids_expected, dev_ids_expected, ledger_source, custodian_key_hex)
    else:
        dev_rows = read_jsonl(pkg / "development-D" / "features.jsonl")
        blind_rows = read_jsonl(pkg / "blind-B" / "features.jsonl")
        for r in dev_rows:
            _require(set(r.keys()) == {"session_id", "label", "split", "group_id", "round", "extractor_version", "feature_names_sha256", "features"}, "D row keys invalid")
            validate_feature_row({k: r[k] for k in ("session_id", "extractor_version", "feature_names_sha256", "features")})
        _require(not non_blind_feature_leaks(dev_rows), "D package metadata leak detected")
        chk = blind_check(blind_rows)
        _require(chk["ok"], "blind package label-strip check failed")
        sealed = read_json(pkg / "custodian-only" / "holdout-labels.sealed.json")
        _require(sealed.get("encrypted") is True and sealed.get("scheme") == "fernet" and "token" in sealed and "data" not in sealed, "custodian bundle not encrypted")
        if custodian_key_hex:
            payload = decrypt_custodian_bundle(sealed, custodian_key_hex)
            _require(set((payload.get("labels") or {}).keys()) == holdout_ids_expected, "custodian label IDs differ from blind B")
        custody_check = {"d_rows": len(dev_rows), "blind_rows": len(blind_rows), "custodian_encrypted": True, "custodian_decrypted_checked": bool(custodian_key_hex), "blind_check": chk}
    counts = att.get("counts", {})
    _require(counts.get("sessions") == len(dev_ids_expected) + len(holdout_ids_expected), "attestation session count differs from package rows")
    return {"ok": True, "gate_status": expected_package_status, "capture_reverified": capture_reverified,
            "evaluation_profile": profile, "profile_notice": _profile_notice(profile),
            "manifest_sha256": manifest_sha, "approval_sha256": approval_sha,
            "code_freeze": code_info, "artifacts": art_info, "custody_package_check": custody_check,
            "corpus_tier": att.get("corpus_tier"), "counts": counts,
            "note": "Package is a validated candidate corpus awaiting primary evaluation and independent R1/R2; no verdict is implied."}


def prepare_redteam_handoff(package_dir: Path | str, out_dir: Path | str, model_dir: Path | str | None = None,
                            evaluator_outputs_dir: Path | str | None = None) -> dict[str, Any]:
    """Copy only public/role-appropriate inputs into a new handoff directory (never custodian labels)."""
    pkg = Path(package_dir); out = Path(out_dir)
    src_dev = pkg / "development-D"; src_blind = pkg / "blind-B"
    _require(src_dev.is_dir() and src_blind.is_dir(), "package development-D/blind-B missing")
    _require(not out.exists(), f"refusing to overwrite existing handoff directory {out}")
    out.mkdir(parents=True)
    copied: dict[str, dict[str, Any]] = {}

    def copy_tree(src: Path, rel_dst: str) -> None:
        dst = out / rel_dst
        shutil.copytree(src, dst)
        for p in sorted(dst.rglob("*")):
            if p.is_file():
                copied[p.relative_to(out).as_posix()] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    for role in ("r1", "r2"):
        copy_tree(src_dev, f"{role}-inputs/development-D")
        copy_tree(src_blind, f"{role}-inputs/blind-B")
    if model_dir:
        md = Path(model_dir)
        _require((md / "model-meta.json").is_file(), "model_dir missing model-meta.json")
        copy_tree(md, "r1-inputs/model")
    if evaluator_outputs_dir:
        eo = Path(evaluator_outputs_dir)
        dst = out / "r1-inputs/evaluator-outputs"; dst.mkdir(parents=True, exist_ok=True)
        for name in ("holdout-scores.jsonl", "calibration-scores.jsonl", "metrics.json"):
            p = eo / name
            _require(p.is_file(), f"evaluator outputs missing {name}")
            shutil.copy2(p, dst / name)
            copied[(dst / name).relative_to(out).as_posix()] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    pkg_rel_path = pkg / "GATE-PACKAGE-MANIFEST.json"
    pkg_rel = read_json(pkg_rel_path) if pkg_rel_path.is_file() else {}
    handoff = {
        "schema": GATE_REDTEAM_HANDOFF_SCHEMA, "gate_status": pkg_rel.get("gate_status", GATE_PACKAGE_STATUS),
        "evaluation_profile": pkg_rel.get("evaluation_profile", EVALUATION_PROFILE_STANDARD),
        "profile_notice": pkg_rel.get("profile_notice"),
        "created_at_utc": utc_now(), "note": "Role-separated handoff; custodian-only labels and keys are deliberately excluded.",
        "r1_inputs": {"development_D": "r1-inputs/development-D", "blind_B": "r1-inputs/blind-B",
                      "model": "r1-inputs/model" if model_dir else None,
                      "evaluator_outputs": "r1-inputs/evaluator-outputs" if evaluator_outputs_dir else None,
                      "obligation": "Reproduce evaluator holdout scores, calibration scores, thresholds and metrics from D/B and frozen model; save scores+calibration_scores JSONL for adjudication."},
        "r2_inputs": {"development_D": "r2-inputs/development-D", "blind_B": "r2-inputs/blind-B",
                      "model": None, "evaluator_outputs": None,
                      "obligation": "Train an independent blind detector using D only; score B before any unblinding; sign submission with scores + calibration scores."},
        "files": copied, "file_table_sha256": sha256_text(canonical_json(copied)),
    }
    write_json(out / "REDTEAM-HANDOFF.json", handoff)
    return handoff


def verify_redteam_submission(name: str, scores_path: Path | str, calibration_scores_path: Path | str,
                              blind_ids: set[str], calibration_ids: set[str]) -> dict[str, Any]:
    """Validate a role's score submission before adjudication (finite scores, exact IDs)."""
    _require(name in ("evaluator", "r1", "r2"), "submission name must be evaluator/r1/r2")
    def load(path: Path | str, expected: set[str], what: str) -> dict[str, float]:
        rows = read_jsonl(path)
        out: dict[str, float] = {}
        for r in rows:
            _require(isinstance(r, dict) and set(r.keys()) == {"session_id", "score"}, f"{name} {what}: row keys must be session_id/score")
            sid = r["session_id"]; score = r["score"]
            _require(isinstance(sid, str) and sid not in out, f"{name} {what}: duplicate/invalid session_id")
            _require(_is_num(score) and math.isfinite(float(score)), f"{name} {what}: non-finite/non-numeric score for {sid}")
            out[sid] = float(score)
        _require(set(out) == expected, f"{name} {what}: session IDs do not match expected set")
        return out
    scores = load(scores_path, blind_ids, "holdout scores")
    cal = load(calibration_scores_path, calibration_ids, "calibration scores")
    return {"ok": True, "name": name, "holdout_rows": len(scores), "calibration_rows": len(cal),
            "scores_path": str(scores_path), "calibration_scores_path": str(calibration_scores_path),
            "scores_sha256": sha256_file(scores_path), "calibration_scores_sha256": sha256_file(calibration_scores_path)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C1 release gate package validation/build/verify and red-team handoff")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--manifest", required=True); b.add_argument("--approval", required=True)
    b.add_argument("--capture-dir", required=True); b.add_argument("--out", required=True); b.add_argument("--code-root", required=True)
    b.add_argument("--deploy-root", default=None)
    v = sub.add_parser("verify"); v.add_argument("--package-dir", required=True); v.add_argument("--manifest", required=True)
    v.add_argument("--approval", required=True); v.add_argument("--code-root", required=True); v.add_argument("--deploy-root", default=None)
    v.add_argument("--capture-dir", default=None)
    h = sub.add_parser("handoff"); h.add_argument("--package-dir", required=True); h.add_argument("--out", required=True)
    h.add_argument("--model-dir", default=None); h.add_argument("--evaluator-outputs-dir", default=None)
    args = ap.parse_args(argv)
    try:
        key = os.environ.get("C1_CUSTODIAN_KEY_HEX")
        if args.cmd == "build":
            rel = build_gate_packages(args.manifest, args.approval, args.capture_dir, args.out, args.code_root, key or "", deploy_root=args.deploy_root)
            print(json.dumps({"gate_status": rel["gate_status"], "run_id": rel["run_id"], "files": len(rel["files"]), "file_table_sha256": rel["file_table_sha256"]}, indent=2)); return 0
        if args.cmd == "verify":
            res = verify_gate_package(args.package_dir, args.manifest, args.approval, args.code_root, deploy_root=args.deploy_root,
                                      capture_dir=args.capture_dir, custodian_key_hex=key)
            print(json.dumps({"ok": res["ok"], "gate_status": res["gate_status"], "capture_reverified": res["capture_reverified"], "counts": res["counts"]}, indent=2)); return 0
        if args.cmd == "handoff":
            hd = prepare_redteam_handoff(args.package_dir, args.out, model_dir=args.model_dir, evaluator_outputs_dir=args.evaluator_outputs_dir)
            print(json.dumps({"schema": hd["schema"], "files": len(hd["files"]), "file_table_sha256": hd["file_table_sha256"]}, indent=2)); return 0
        raise C1Error("unknown command")
    except C1Error as e:
        print(f"C1_ERROR: {e}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
