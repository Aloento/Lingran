"""Offline tests for release-grade C1 gate planning/validation/packaging."""
from __future__ import annotations

import base64
import contextlib
import copy
import datetime as _dt
import hashlib
import json
import os
import platform as py_platform
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from c1.common import (
    C1Error, DESIGN_SHA256, NORMAL_PROFILES, NORMAL_RATE_CAPS_MBPS, NORMAL_RATE_CAP_VERSION,
    PLAN_V12_SHA256, WORKLOADS, canonical_json, read_json, read_jsonl, sha256_file, sha256_text,
    write_json, write_jsonl,
)
from c1.features import FEATURE_NAMES_SHA256, extract_feature_dict, validate_feature_row
from c1.features import FEATURE_NAMES
from c1.gate import (
    GATE_APPROVAL_DECISION, GATE_APPROVAL_SCHEMA, GATE_BPF_TEMPLATE, GATE_CANDIDATE_STATUS,
    GATE_CAPTURE_SCHEMA, GATE_CAPTURE_STATUS, GATE_DRAIN_S, GATE_MANIFEST_SCHEMA, GATE_PLAN_SCHEMA, GATE_SESSION_SCHEMA,
    GATE_CI_SMALL_CAPTURE_STATUS, GATE_CI_SMALL_PACKAGE_STATUS, GATE_CI_SMALL_PLAN_STATUS,
    GATE_CI_SMALL_PROFILE_NOTICE, GATE_CI_SMALL_SMOKE_STATUS,
    GATE_LOW_SPEC_CAPTURE_STATUS, GATE_LOW_SPEC_PLAN_STATUS, GATE_LOW_SPEC_PROFILE_NOTICE,
    GATE_LOW_SPEC_SMOKE_STATUS, GATE_SMOKE_SCHEMA, GATE_SMOKE_STATUS,
    MacvlanClient, _PeerRuntime, _aggregate_smoke_measurements, _cleanup_generated_paths,
    _execute_block_with_retry, _generate_peer_assets, _issue_s2_token, _managed_harness_env,
    _peer_probe_tcp_ready, _peer_probe_udp_ready, _peer_stop_cleanup_ok,
    _resolved_candidate_env, _s2_cover_listener_port, evaluator_file_entries,
    host_load_limits, plan_gate_capture, validate_gate_approval, validate_gate_manifest,
    validate_gate_smoke_manifest, run_gate_smoke,
    run_gate_capture,
    _run_one_gate_session,
    verify_gate_artifacts, verify_gate_code_freeze,
)
from c1.package import (
    GATE_PACKAGE_STATUS, _validate_custody_package_files, _validate_schedules_against_manifest,
    build_gate_packages, prepare_redteam_handoff, validate_gate_capture, verify_gate_package,
    verify_redteam_submission,
)
from c1.schedule import make_normal_schedule, make_tunnel_schedule
from c1.custody import build_packages

CODE_ROOT = ROOT


def _make_deploy(root: Path) -> dict:
    files = {
        "bin/s2-cli": b"fake s2 client binary\n",
        "bin/s2-server": b"fake s2 server binary\n",
        "bin/u2-cli": b"fake u2 client binary\n",
        "bin/u2-server": b"fake u2 server binary\n",
        "bin/upstream-u2": b"fake upstream u2 linux binary\n",
        "lib/libmsquic.so": b"fake msquic shared library\n",
    }
    out = {}
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        if os.name == "posix":
            os.chmod(p, 0o755)
        out[rel] = {"sha256": sha256_text_bytes(data), "bytes": len(data)}
    return out


def sha256_text_bytes(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def make_manifest(deploy_root: Path) -> dict:
    bins = _make_deploy(deploy_root)
    scope = "C1 release gate capture candidate run for a frozen manifest"
    normal = 30000
    per = 4
    return {
        "schema": GATE_MANIFEST_SCHEMA,
        "mode": "gate_candidate",
        "gate_status": GATE_CANDIDATE_STATUS,
        "run_id": "c1-release-offline-test-01",
        "governing": {
            "plan_v1_2_sha256": PLAN_V12_SHA256,
            "c1_design_sha256": DESIGN_SHA256,
            "preregistration_path": "tmp/v1.0.0-run/reports/anti-detect-c1-release-preregistration-v1.md",
            "preregistration_sha256": "a" * 64,
        },
        "platform": {
            "os": "linux", "arch": "x86_64", "hostname": "c1-gate-host",
            "cpu_count": 4, "ns_uplink": "eth0", "prefix_len": 24,
            "gateway_ip": "10.20.0.1",
            "ipv4_pool": ["10.20.0.11", "10.20.0.12", "10.20.0.13", "10.20.0.14"],
        },
        "runtime": {
            "deploy_root": "/home/ubuntu/c1-release",
            "output_root": "/home/ubuntu/c1-release/results",
            "host_load_policy": host_load_limits(4),
        },
        "path": {
            "kind": "routed_external_peer", "peer_host": "203.0.113.10",
            "target_host": "203.0.113.10", "target_tcp_port": 18443, "target_udp_port": 18444,
        },
        "candidates": {
            "S2": {"launch_cmd": ["/home/ubuntu/c1-release/bin/s2-cli", "--config", "/home/ubuntu/c1-release/config/s2-client.json", "--trust-root", "/home/ubuntu/c1-release/config/root.pem"],
                   "proxy_host": "127.0.0.1", "proxy_port": 1080, "ready_timeout_s": 30,
                   # privacy-scan: allow-next-line secret.assignment reason="Manifest env reference name uses a token label; literal value is an ENV reference, not a credential"
                   "env": {"LINGRAN_C1_TOKEN": "ENV:LINGRAN_C1_TOKEN"}},
            "U2": {"launch_cmd": ["/home/ubuntu/c1-release/bin/u2-cli", "-config", "/home/ubuntu/c1-release/config/u2-yamabiko.toml"],
                   "proxy_host": "127.0.0.1", "proxy_port": 1080, "ready_timeout_s": 30,
                   # privacy-scan: allow-next-line secret.assignment reason="Manifest env reference name only; value is an ENV reference for the upstream U2 binary, not a credential"
                   "env": {"TSUBASA_PASSWORD": "ENV:TSUBASA_PASSWORD"}},
        },
        "capture": {
            "isolation": "per_session_netns", "vantage": "client_edge_macvlan",
            "snaplen": 96, "orig_len_preserved": True, "keep_audit_pcap": False,
            "buffer_kib": 4096, "post_worker_drain_s": GATE_DRAIN_S,
            "bpf_template": GATE_BPF_TEMPLATE, "tcpdump_bin": "/usr/bin/tcpdump",
            "fresh_candidate_process_per_session": True, "require_kernel_drops_zero": True,
            "tail_gap_gate_condition": False, "max_block_attempts": 3,
        },
        "peer": {
            "bind_host": "0.0.0.0", "namespace": None,
            "s2": {"server_binary": "bin/s2-server", "listener_port": 19443,
                   "server_config": "config/s2-server.json", "client_config": "config/s2-client.json",
                   # privacy-scan: allow-next-line secret.assignment reason="Directory path schema key for the token store; no credential value is present"
                   "root_cert": "config/root.pem", "pki_dir": "runtime/pki", "token_store_dir": "runtime/s2-tokens",
                   "token_label": "c1-release-test", "token_lifetime_days": 1, "token_env": "LINGRAN_C1_TOKEN", "ready_timeout_s": 30},
            "u2": {"server_binary": "bin/u2-server", "listener_port": 19444, "client_config": "config/u2-yamabiko.toml",
                   "password_env": "TSUBASA_PASSWORD", "tun_name": "tsbup0", "tun_addr": "10.252.0.1/24", "ready_timeout_s": 30},
        },
        "tunnel": {
            "candidates": ["S2", "U2"], "workloads": list(WORKLOADS.keys()),
            "rounds": 15, "per_cell_per_round": per, "seed": 20261230,
        },
        "normal": {
            "total": normal, "rounds": 15, "observation_s": 30.0,
            "profiles": list(NORMAL_PROFILES), "slots": 4, "seed": 20261230,
            "rate_cap_version": NORMAL_RATE_CAP_VERSION,
            "rate_caps_mbps": dict(NORMAL_RATE_CAPS_MBPS),
            "udp_port": 18444,
        },
        "budget": {
            "measured_profile_bytes": {p: 1387500 for p in NORMAL_PROFILES},
            "measured_tunnel_bytes": {"W1": 20000, "W2": 50000, "W3": 100000, "W4": 100000, "W5": 80000, "W6": 60000},
            "smoke_sessions_per_profile": 3,
            "wire_overhead_factor": 1.04,
            "safety_headroom_fraction": 0.15,
            "hard_transfer_cap_bytes": 128 * 1024 * 1024 * 1024,
            "hard_disk_cap_bytes": 128 * 1024 * 1024 * 1024,
            "disk_reserve_bytes": 4 * 1024 * 1024 * 1024,
            "projected_disk_bytes_target": 60 * 1000 * 1000 * 1000,
        },
        "evaluator": {
            "commit": "49c8f4dd00000000000000000000000000000000",
            "files": evaluator_file_entries(CODE_ROOT),
        },
        "custodian": {
            "name": "Custodian A (independent)", "key_delivery": "out-of-band runtime env injection",
            "holds_labels_until_adjudication": True,
        },
        "red_team": {
            "r1_name": "R1 Reproducer", "r2_name": "R2 Blind Detector",
            "protocol_document_sha256": "b" * 64,
            "independent_of_candidate_authors": True,
            "blind_before_unblinding_attested": True,
        },
        "artifacts": {
            "candidates": {
                "S2": {"commit": "800e7cca" + "0" * 32, "archive_sha256": "c" * 64,
                       "binaries": {"bin/s2-cli": bins["bin/s2-cli"], "bin/s2-server": bins["bin/s2-server"]}},
                "U2": {"commit": "c61def00" + "0" * 32, "archive_sha256": "d" * 64,
                       "binaries": {"bin/u2-cli": bins["bin/u2-cli"]}},
            },
            "upstream": {"version": "v314.03-official-linux",
                         "archive_sha256": "e" * 64,
                         "binaries": {"bin/upstream-u2": bins["bin/upstream-u2"], "bin/u2-server": bins["bin/u2-server"], "lib/libmsquic.so": bins["lib/libmsquic.so"]}},
        },
        "window_request": {
            "earliest_start_utc": "2027-01-01T00:00:00Z", "latest_end_utc": "2027-01-07T00:00:00Z",
            "max_duration_hours": 24,
        },
        "approval_request": {
            "schema": GATE_APPROVAL_SCHEMA, "decision": GATE_APPROVAL_DECISION,
            "gate_status": GATE_CANDIDATE_STATUS, "scope": scope,
        },
    }


def make_approval(manifest_sha: str, scope: str, start: str = "2027-01-02T00:00:00Z",
                  end: str = "2027-01-03T00:00:00Z") -> dict:
    return {
        "schema": GATE_APPROVAL_SCHEMA, "decision": GATE_APPROVAL_DECISION,
        "gate_status": GATE_CANDIDATE_STATUS, "approved_manifest_sha256": manifest_sha,
        "granted_by": "release-lead", "granted_at_utc": "2027-01-01T12:00:00Z",
        "scope": scope, "host_exclusive_confirmed": True,
        "no_gate_verdict_claim_acknowledged": True, "frozen_artifacts_accepted": True,
        "custodian_and_redteam_assignments_accepted": True, "exact_manifest_only": True,
        "granted_window_utc": {"start": start, "end": end},
    }


class GateReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.deploy = self.tmp / "deploy"
        self.man = make_manifest(self.deploy)

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_manifest_validates_and_projects(self) -> None:
        man = validate_gate_manifest(copy.deepcopy(self.man))
        proj = man.pop("_validated_projection")
        self.assertEqual(proj["tunnel_sessions"], 2 * 6 * 15 * 4)
        self.assertEqual(proj["normal_training_corpus_sessions"], 30000)
        self.assertEqual(proj["minimum_tunnel_sessions"], 720)
        self.assertEqual(proj["projection_target"]["wire_bytes"], proj["projection_minimum"]["wire_bytes"])
        self.assertGreater(proj["estimated_tunnel_wall_hours"], 0)
        self.assertGreater(proj["estimated_normal_wall_hours"], 0)
        # Target schedule validates as well.
        target = copy.deepcopy(self.man)
        target["normal"]["total"] = 50000
        target["tunnel"]["per_cell_per_round"] = 8
        target["budget"]["projected_disk_bytes_target"] = 100 * 1000 * 1000 * 1000
        m2 = validate_gate_manifest(target)
        p2 = m2.pop("_validated_projection")
        self.assertEqual(p2["tunnel_sessions"], 1440)
        self.assertGreater(p2["projection_target"]["wire_bytes"], p2["projection_minimum"]["wire_bytes"])

    def test_manifest_rejects_placeholders_and_bad_fields(self) -> None:
        cases = []
        def mut(label, fn):
            m = copy.deepcopy(self.man); fn(m); cases.append((label, m))
        mut("schema", lambda m: m.__setitem__("schema", "wrong"))
        mut("mode", lambda m: m.__setitem__("mode", "non_gate"))
        mut("gate_status", lambda m: m.__setitem__("gate_status", "NOT_A_GATE"))
        mut("plan_hash", lambda m: m["governing"].__setitem__("plan_v1_2_sha256", "0" * 64))
        mut("prereg_placeholder", lambda m: m["governing"].__setitem__("preregistration_path", "TBD"))
        mut("os", lambda m: m["platform"].__setitem__("os", "windows"))
        mut("arch", lambda m: m["platform"].__setitem__("arch", "riscv64"))
        mut("cpu", lambda m: m["platform"].__setitem__("cpu_count", 2))
        mut("uplink", lambda m: m["platform"].__setitem__("ns_uplink", "bad interface!"))
        mut("loopback_pool", lambda m: m["platform"].__setitem__("ipv4_pool", ["127.0.0.2", "10.20.0.12", "10.20.0.13", "10.20.0.14"]))
        mut("pool_dup", lambda m: m["platform"].__setitem__("ipv4_pool", ["10.20.0.11", "10.20.0.11", "10.20.0.13", "10.20.0.14"]))
        mut("pool_outside", lambda m: m["platform"].__setitem__("ipv4_pool", ["10.250.0.11", "10.250.0.12", "10.250.0.13", "10.250.0.14"]))
        mut("pool_too_small", lambda m: m["platform"].__setitem__("ipv4_pool", ["10.20.0.11", "10.20.0.12", "10.20.0.13"]))
        mut("tmp_root", lambda m: m["runtime"].__setitem__("deploy_root", "/tmp/c1"))
        mut("out_mismatch", lambda m: m["runtime"].__setitem__("output_root", "/home/ubuntu/other/results"))
        mut("host_policy", lambda m: m["runtime"].__setitem__("host_load_policy", {"ncpu": 4}))
        mut("path_kind", lambda m: m["path"].__setitem__("kind", "loopback"))
        mut("peer_loopback", lambda m: (m["path"].__setitem__("peer_host", "127.0.0.1"), m["path"].__setitem__("target_host", "127.0.0.1")))
        mut("target_diff", lambda m: m["path"].__setitem__("target_host", "203.0.113.11"))
        mut("proxy_host", lambda m: m["candidates"]["S2"].__setitem__("proxy_host", "0.0.0.0"))
        mut("launch_not_listed", lambda m: m["candidates"]["S2"].__setitem__("launch_cmd", ["/home/ubuntu/c1-release/bin/other"]))
        mut("env_literal", lambda m: m["candidates"]["S2"]["env"].__setitem__("TOKEN", "TBD"))
        mut("snaplen", lambda m: m["capture"].__setitem__("snaplen", 128))
        mut("keep_pcap", lambda m: m["capture"].__setitem__("keep_audit_pcap", True))
        mut("drain", lambda m: m["capture"].__setitem__("post_worker_drain_s", 1.0))
        mut("isolation", lambda m: m["capture"].__setitem__("isolation", "none"))
        mut("tail_gap_gate", lambda m: m["capture"].__setitem__("tail_gap_gate_condition", True))
        mut("attempts", lambda m: m["capture"].__setitem__("max_block_attempts", 1))
        mut("tunnel_candidates", lambda m: m["tunnel"].__setitem__("candidates", ["S2"]))
        mut("workloads", lambda m: m["tunnel"].__setitem__("workloads", ["W1", "W2"]))
        mut("per_cell", lambda m: m["tunnel"].__setitem__("per_cell_per_round", 6))
        mut("normal_total", lambda m: m["normal"].__setitem__("total", 1000))
        mut("obs", lambda m: m["normal"].__setitem__("obs" if False else "observation_s", 20.0))
        mut("rate_caps", lambda m: m["normal"]["rate_caps_mbps"].__setitem__("web", 0.99))
        mut("profiles", lambda m: m["normal"].__setitem__("profiles", ["web", "streaming"]))
        mut("smoke", lambda m: m["budget"].__setitem__("smoke_sessions_per_profile", 1))
        mut("measured_missing", lambda m: m["budget"]["measured_tunnel_bytes"].pop("W6"))
        mut("cap_over_policy", lambda m: m["budget"].__setitem__("hard_transfer_cap_bytes", 200 * 1024 * 1024 * 1024))
        mut("no_headroom", lambda m: m["budget"].__setitem__("safety_headroom_fraction", 0.0))
        mut("disk_over_cap", lambda m: m["budget"].__setitem__("projected_disk_bytes_target", 140 * 1024 * 1024 * 1024))
        mut("evaluator_missing_file", lambda m: m["evaluator"]["files"].pop("c1/gate.py"))
        mut("custodian_placeholder", lambda m: m["custodian"].__setitem__("name", "TBD"))
        mut("custodian_hold", lambda m: m["custodian"].__setitem__("holds_labels_until_adjudication", False))
        mut("r1_same", lambda m: m["red_team"].__setitem__("r2_name", m["red_team"]["r1_name"]))
        mut("redteam_indep", lambda m: m["red_team"].__setitem__("independent_of_candidate_authors", False))
        mut("artifact_hash", lambda m: m["artifacts"]["candidates"]["S2"]["binaries"]["bin/s2-cli"].__setitem__("sha256", "xyz"))
        mut("window_reversed", lambda m: m["window_request"].__setitem__("latest_end_utc", "2026-12-01T00:00:00Z"))
        mut("approval_request_decision", lambda m: m["approval_request"].__setitem__("decision", "NOPE"))
        for label, m in cases:
            with self.subTest(label=label):
                with self.assertRaises(C1Error):
                    validate_gate_manifest(m)

    def test_approval_exact_hash_flags_and_window(self) -> None:
        mp = self.tmp / "manifest.json"
        write_json(mp, self.man)
        msha = sha256_file(mp)
        appr = make_approval(msha, self.man["approval_request"]["scope"])
        now = __import__("datetime").datetime(2027, 1, 2, 6, 0, 0, tzinfo=__import__("datetime").timezone.utc)
        res = validate_gate_approval(self.man, msha, appr, now=now)
        self.assertEqual(res["manifest_sha256"], msha)
        bad_cases = []
        def bad(label, fn):
            a = copy.deepcopy(appr); fn(a); bad_cases.append((label, a))
        bad("wrong_hash", lambda a: a.__setitem__("approved_manifest_sha256", "f" * 64))
        bad("wrong_decision", lambda a: a.__setitem__("decision", "APPROVE"))
        bad("wrong_status", lambda a: a.__setitem__("gate_status", "NOT_A_GATE"))
        bad("missing_flag", lambda a: a.__setitem__("host_exclusive_confirmed", False))
        bad("missing_exact", lambda a: a.pop("exact_manifest_only"))
        bad("scope", lambda a: a.__setitem__("scope", a["scope"] + " changed"))
        bad("future_grant", lambda a: a.__setitem__("granted_at_utc", "2027-01-04T00:00:00Z"))
        bad("outside_bounds", lambda a: a.__setitem__("granted_window_utc", {"start": "2027-01-08T00:00:00Z", "end": "2027-01-09T00:00:00Z"}))
        bad("too_long", lambda a: a.__setitem__("granted_window_utc", {"start": "2027-01-02T00:00:00Z", "end": "2027-01-04T00:00:00Z"}))
        for label, a in bad_cases:
            with self.subTest(label=label):
                with self.assertRaises(C1Error):
                    validate_gate_approval(self.man, msha, a, now=now)
        with self.assertRaises(C1Error):
            validate_gate_approval(self.man, msha, appr, now=__import__("datetime").datetime(2027, 1, 3, 0, 0, 0, tzinfo=__import__("datetime").timezone.utc))
        # Packaging/re-verification can validate an already-completed window with check_now=False.
        validate_gate_approval(self.man, msha, appr, now=__import__("datetime").datetime(2028, 1, 1, 0, 0, 0, tzinfo=__import__("datetime").timezone.utc), check_now=False)

    def test_plan_and_schedule_structure(self) -> None:
        mp = self.tmp / "manifest.json"; write_json(mp, self.man)
        plan_dir = self.tmp / "plan"
        plan = plan_gate_capture(mp, plan_dir)
        self.assertEqual(plan["schema"], GATE_PLAN_SCHEMA)
        self.assertEqual(plan["status"], "PLAN_ONLY")
        self.assertNotEqual(plan["gate_status"], "C1_GATE")
        self.assertIn("NOT_A_RESULT", plan["gate_status"])
        with self.assertRaises(C1Error):
            plan_gate_capture(mp, plan_dir)
        t = read_json(plan_dir / "schedules/tunnel-schedule.json")
        n = read_json(plan_dir / "schedules/normal-schedule.json")
        info = _validate_schedules_against_manifest(self.man, t, n)
        self.assertEqual(info["counts"], {"tunnel": 720, "normal": 30000})
        self.assertEqual(info["corpus_tier"], "minimum")
        self.assertEqual(len(info["tunnel_train_groups"]), 12)
        # Corrupt schedule tests.
        def bad(label, fn, expect=None):
            tt = copy.deepcopy(t); nn = copy.deepcopy(n); fn(tt, nn)
            with self.subTest(label=label):
                with self.assertRaises(C1Error):
                    _validate_schedules_against_manifest(self.man, tt, nn)
        bad("dup_sid", lambda tt, nn: tt["sessions"][1].__setitem__("session_id", tt["sessions"][0]["session_id"]))
        bad("bad_split", lambda tt, nn: tt["sessions"][0].__setitem__("split", "calibration"))
        bad("group_changed", lambda tt, nn: tt["sessions"][0].__setitem__("dev_group", "TG-deadbeefdeadbeef"))
        bad("normal_round_split", lambda tt, nn: nn["sessions"][0].__setitem__("split", "holdout"))
        bad("normal_order", lambda tt, nn: nn["sessions"][0].__setitem__("order_in_block", 999999))
        bad("tunnel_cell_count", lambda tt, nn: tt["sessions"].pop())
        bad("normal_zero", lambda tt, nn: nn.__setitem__("sessions", []))

    def test_code_freeze_and_artifacts(self) -> None:
        man = validate_gate_manifest(copy.deepcopy(self.man)); man.pop("_validated_projection", None)
        a = verify_gate_artifacts(man, self.deploy)
        self.assertTrue(a["ok"])
        c = verify_gate_code_freeze(man, CODE_ROOT)
        self.assertTrue(c["ok"])
        # Tamper one deploy file.
        p = self.deploy / "bin/u2-cli"; orig = p.read_bytes(); p.write_bytes(orig + b"x")
        with self.assertRaises(C1Error):
            verify_gate_artifacts(man, self.deploy)
        p.write_bytes(orig)
        # Copy code tree to temp, tamper gate.py, update manifest table accordingly; extra file detection.
        code = self.tmp / "code"
        (code / "c1").mkdir(parents=True)
        for rel in man["evaluator"]["files"]:
            src = CODE_ROOT / rel
            (code / rel).write_bytes(src.read_bytes())
        man2 = copy.deepcopy(man)
        man2["evaluator"]["files"] = evaluator_file_entries(code)
        verify_gate_code_freeze(man2, code)
        (code / "c1/gate.py").write_text((code / "c1/gate.py").read_text(encoding="utf-8") + "\n# tamper\n", encoding="utf-8")
        with self.assertRaises(C1Error):
            verify_gate_code_freeze(man2, code)
        man2["evaluator"]["files"] = evaluator_file_entries(code)
        (code / "c1/extra_unreviewed.py").write_text("x = 1\n", encoding="utf-8")
        with self.assertRaises(C1Error):
            verify_gate_code_freeze(man2, code)

    def test_block_retry_infra_only_and_attempt_artifacts(self) -> None:
        def fake_session(sid: str, failure: str | None, feat_row: dict) -> dict:
            return {"schema": GATE_SESSION_SCHEMA, "gate_status": GATE_CAPTURE_STATUS, "session_id": sid,
                    "ok": failure is None, "failure_class": failure, "errors": [] if failure is None else [failure],
                    "feature_row_sha256": "0" * 64, "_feature_row": feat_row}
        feat = {"session_id": "sid-1", "extractor_version": "v", "feature_names_sha256": "h", "features": []}
        out = self.tmp / "out"
        calls = []
        def attempt(n):
            calls.append(n)
            if n == 1:
                return [fake_session("sid-1", "infra", feat)], True
            return [fake_session("sid-1", None, feat)], False
        recs, used = _execute_block_with_retry("normal-round-00", attempt, out, 3)
        self.assertEqual(used, 2); self.assertEqual(calls, [1, 2])
        self.assertTrue((out / "blocks/normal-round-00/attempt-1/block.json").is_file())
        self.assertTrue((out / "blocks/normal-round-00/attempt-2/sessions/sid-1.json").is_file())
        self.assertTrue((out / "blocks/normal-round-00/attempt-2/features/sid-1.json").is_file())
        # Workload-integrity failure never retries (fake returns non-infra on attempt 1).
        out2 = self.tmp / "out2"; calls2 = []
        def attempt_work(n):
            calls2.append(n)
            return [fake_session("sid-1", "workload_integrity", feat)], False
        recs2, used2 = _execute_block_with_retry("tunnel-round-00", attempt_work, out2, 3)
        self.assertEqual(used2, 1); self.assertEqual(calls2, [1]); self.assertEqual(recs2[0]["failure_class"], "workload_integrity")
        # Exhausted infra retries raise.
        out3 = self.tmp / "out3"
        with self.assertRaises(C1Error):
            _execute_block_with_retry("normal-round-01", lambda n: ([fake_session("sid-1", "infra", feat)], True), out3, 2)
        self.assertTrue((out3 / "blocks/normal-round-01/attempt-2/block.json").is_file())

    def test_macvlan_client_rejects_bad_tag_and_requires_linux(self) -> None:
        with self.assertRaises(C1Error):
            MacvlanClient("BAD TAG", "10.20.0.11", 24, "10.20.0.1", "eth0")
        c = MacvlanClient("abc123", "10.20.0.11", 24, "10.20.0.1", "eth0")
        self.assertLessEqual(len(c.ns), 15); self.assertLessEqual(len(c.iface), 15)
        if os.name != "posix" or sys.platform != "linux":
            with self.assertRaises(C1Error):
                c.setup()

    def _fake_crypto(self):
        class _FakeFernet:
            def __init__(self, key): self.key = key
            def encrypt(self, data):
                return b"ENC:" + base64.urlsafe_b64encode(data)
        class _FakeFernetDec:
            def __init__(self, key): self.key = key
            def encrypt(self, data): return b"ENC:" + base64.urlsafe_b64encode(data)
            def decrypt(self, token):
                assert token.startswith(b"ENC:")
                return base64.urlsafe_b64decode(token[4:])
        fake = types.ModuleType("cryptography.fernet"); fake.Fernet = _FakeFernetDec
        mk = types.ModuleType("cryptography"); mk.fernet = fake
        return {"cryptography": mk, "cryptography.fernet": fake}

    def test_custody_package_privacy_and_label_binding_small(self) -> None:
        # Small structural fixture (below gate minima; tests privacy helper only, not a gate package).
        t = make_tunnel_schedule("small-privacy-test", rounds=1, per_cell_per_round=2, seed=1)
        n = make_normal_schedule("small-privacy-test", total=15, rounds=5, seed=1)
        feats = {}
        for row in t["sessions"] + n["sessions"]:
            sid = row["session_id"]
            feats[sid] = {"session_id": sid, "extractor_version": "c1-shape-v1", "feature_names_sha256": FEATURE_NAMES_SHA256,
                          "features": [0.0] * 281}
        out = self.tmp / "pkg"
        key = "11" * 32
        with mock.patch.dict(sys.modules, self._fake_crypto()):
            build_packages(out, t, n, feats, encrypt=True, custodian_key_hex=key, gate_status=GATE_PACKAGE_STATUS)
            ledger_by_sid = {r["session_id"]: r for r in t["sessions"] + n["sessions"]}
            holdout = {sid for sid, r in ledger_by_sid.items() if r["split"] == "holdout"}
            dev = {sid for sid, r in ledger_by_sid.items() if r["split"] != "holdout"}
            res = _validate_custody_package_files(out, holdout, dev, ledger_by_sid, key)
            self.assertTrue(res["custodian_encrypted"]); self.assertTrue(res["custodian_decrypted_checked"])
            self.assertTrue(res["blind_check"]["ok"])
            # Plaintext token tampering / non-encrypted package is rejected.
            sealed_path = out / "custodian-only/holdout-labels.sealed.json"
            sealed = read_json(sealed_path); sealed_saved = copy.deepcopy(sealed)
            sealed["encrypted"] = False; write_json(sealed_path, sealed)
            with self.assertRaises(C1Error):
                _validate_custody_package_files(out, holdout, dev, ledger_by_sid, None)
            write_json(sealed_path, sealed_saved)

    def test_redteam_submission_and_handoff(self) -> None:
        blind = {"s1", "s2", "s3"}; cal = {"c1", "c2"}
        d = self.tmp / "sub"; d.mkdir()
        write_jsonl(d / "scores.jsonl", [{"session_id": s, "score": 0.1 * (i + 1)} for i, s in enumerate(sorted(blind))])
        write_jsonl(d / "cal.jsonl", [{"session_id": s, "score": 0.2 * (i + 1)} for i, s in enumerate(sorted(cal))])
        ok = verify_redteam_submission("r2", d / "scores.jsonl", d / "cal.jsonl", blind, cal)
        self.assertTrue(ok["ok"])
        write_jsonl(d / "bad.jsonl", [{"session_id": "s1", "score": 0.1}, {"session_id": "s1", "score": 0.2}, {"session_id": "s2", "score": 0.3}])
        with self.assertRaises(C1Error):
            verify_redteam_submission("r2", d / "bad.jsonl", d / "cal.jsonl", blind, cal)
        # Handoff copies role-separated public packages and never custodian labels.
        pkg = self.tmp / "fake-pkg"
        (pkg / "development-D").mkdir(parents=True); (pkg / "blind-B").mkdir(parents=True); (pkg / "custodian-only").mkdir(parents=True)
        (pkg / "development-D/features.jsonl").write_text("{}\n", encoding="utf-8")
        (pkg / "blind-B/features.jsonl").write_text("{}\n", encoding="utf-8")
        (pkg / "custodian-only/holdout-labels.sealed.json").write_text("{}", encoding="utf-8")
        model = self.tmp / "model"; model.mkdir(); (model / "model-meta.json").write_text("{}", encoding="utf-8")
        hd = prepare_redteam_handoff(pkg, self.tmp / "handoff", model_dir=model)
        self.assertTrue((self.tmp / "handoff/r1-inputs/blind-B/features.jsonl").is_file())
        self.assertTrue((self.tmp / "handoff/r2-inputs/model").exists() is False)
        self.assertFalse(any("custodian" in k for k in hd["files"]))
        with self.assertRaises(C1Error):
            prepare_redteam_handoff(pkg, self.tmp / "handoff", model_dir=model)  # refuse overwrite

    def _make_capture_fixture(self, *, low_spec: bool = False, ci_small: bool = False) -> tuple[Path, Path, dict, dict]:
        """Full ledger/capture/feature files for a small schedule; schedule minima check is patched."""
        man = copy.deepcopy(self.man)
        if low_spec:
            man["evaluation_profile"] = "low-spec"
            man["runtime"]["host_load_policy"] = host_load_limits(int(man["platform"]["cpu_count"]), "low-spec")
        if ci_small:
            man["evaluation_profile"] = "ci-small"
            man["normal"]["total"] = 3000
            man["tunnel"]["per_cell_per_round"] = 2
            man["runtime"]["host_load_policy"] = host_load_limits(int(man["platform"]["cpu_count"]), "ci-small")
        suffix = "-low" if low_spec else "-ci-small" if ci_small else ""
        mp = self.tmp / f"fixture-manifest{suffix}.json"; write_json(mp, man)
        msha = sha256_file(mp)
        appr = make_approval(msha, man["approval_request"]["scope"])
        ap = self.tmp / f"fixture-approval{suffix}.json"; write_json(ap, appr)
        asha = sha256_file(ap)
        t = make_tunnel_schedule(man["run_id"], rounds=1, per_cell_per_round=2, seed=1)
        n = make_normal_schedule(man["run_id"], total=50, rounds=10, seed=1)
        cap = self.tmp / f"fixture-capture{suffix}"; (cap / "schedules").mkdir(parents=True)
        write_json(cap / "schedules/tunnel-schedule.json", t)
        write_json(cap / "schedules/normal-schedule.json", n)
        pool = man["platform"]["ipv4_pool"]
        status = GATE_LOW_SPEC_CAPTURE_STATUS if low_spec else GATE_CI_SMALL_CAPTURE_STATUS if ci_small else GATE_CAPTURE_STATUS
        eval_profile = "low-spec" if low_spec else "ci-small" if ci_small else "standard"
        notice = GATE_LOW_SPEC_PROFILE_NOTICE if low_spec else GATE_CI_SMALL_PROFILE_NOTICE if ci_small else None
        entries = []
        feat_rows_by_sid = {}
        sec = 0
        for idx, row in enumerate(t["sessions"] + n["sessions"]):
            sid = row["session_id"]
            if row["kind"] == "tunnel":
                wu = int(round(float(WORKLOADS[row["workload"]]["feature_window_s"]) * 1_000_000))
                dur = wu // 1_000_000
            else:
                wu = 30_000_000; dur = 30
            start_dt = __import__("datetime").datetime(2027, 1, 2, 1, 0, 0, tzinfo=__import__("datetime").timezone.utc) + __import__("datetime").timedelta(seconds=sec)
            sec += max(1, dur) + 2
            end_dt = start_dt + __import__("datetime").timedelta(seconds=max(1, dur))
            ip = pool[idx % len(pool)]
            ns = f"c1g-fixture{idx:04d}"
            bpf = GATE_BPF_TEMPLATE.format(client_ip=ip, peer_host=man["path"]["peer_host"])
            feat = {"session_id": sid, "extractor_version": "c1-shape-v1", "feature_names_sha256": FEATURE_NAMES_SHA256,
                    "features": [0.0] * len(FEATURE_NAMES)}
            validate_feature_row(feat)
            feature_sha = sha256_text(canonical_json(feat) + "\n")
            rec = {
                "schema": GATE_SESSION_SCHEMA, "gate_status": status, "evaluation_profile": eval_profile, "run_id": man["run_id"],
                "session_id": sid, "kind": row["kind"], "label": row["label"], "candidate": row["candidate"], "workload": row["workload"],
                "profile": row["profile"], "round": row["round"], "split": row["split"], "dev_group": row["dev_group"],
                "order_in_block": row["order_in_block"], "capture_seed": row["capture_seed"],
                "ok": True, "failure_class": None, "errors": [],
                "topology": {"ns": ns, "iface": "c1mfix", "isolation": "per_session_netns", "vantage": "client_edge_macvlan",
                             "client_ip": ip, "peer_host": man["path"]["peer_host"], "uplink": "eth0", "prefix_len": 24},
                "bpf_filter": bpf, "candidate_fresh_process": True if row["kind"] == "tunnel" else None,
                "capture": {"snaplen": 96, "buffer_kib": 4096, "post_worker_drain_s": GATE_DRAIN_S,
                            "packets_captured": 100, "packets_received_by_filter": 100, "packets_dropped_by_kernel": 0,
                            "captured_equals_received_minus_dropped": True, "packets_matched": 100, "packets_skipped": 0,
                            "non_ip_packets": 0, "ip_mismatched_packets": 0, "pcap_sha256": "a" * 64, "pcap_bytes": 1000,
                            "pcap_retained": False, "raw_sha256": "b" * 64, "raw_records": 100, "attribution_ok": True,
                            "tcpdump_exit_code": 0, "tcpdump_stderr_sha256": "c" * 64},
                "worker": {"completed": True, "integrity_ok": True, "timed_out": False, "errors": [], "worker_rc": 0,
                           "worker_timed_out": False, "flow_count": 1, "bytes_sent": 0, "bytes_received": 1000},
                "feature_window_us": wu, "feature_row_sha256": feature_sha,
                "started_at_utc": start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "ended_at_utc": end_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            block_key = f"{row['kind']}-round-{int(row['round']):02d}"
            bdir = cap / "blocks" / block_key / "attempt-1"
            (bdir / "sessions").mkdir(parents=True, exist_ok=True); (bdir / "features").mkdir(parents=True, exist_ok=True)
            sf = bdir / "sessions" / f"{sid}.json"; ff = bdir / "features" / f"{sid}.json"
            write_json(sf, rec); write_json(ff, feat)
            ent = dict(rec); ent.update({"block_id": block_key, "block_attempt": 1,
                                         "session_file": str(sf.relative_to(cap)).replace(os.sep, "/"), "session_file_sha256": sha256_file(sf),
                                         "feature_file": str(ff.relative_to(cap)).replace(os.sep, "/"), "feature_file_sha256": sha256_file(ff)})
            entries.append(ent); feat_rows_by_sid[sid] = feat
        feat_path = cap / "features/all.jsonl"
        write_jsonl(feat_path, [feat_rows_by_sid[e["session_id"]] for e in entries])
        ledger = {"schema": GATE_CAPTURE_SCHEMA + "-ledger", "gate_status": status, "evaluation_profile": eval_profile,
                  "profile_notice": notice, "run_id": man["run_id"],
                  "manifest_sha256": msha, "approval_sha256": asha,
                  "tunnel_schedule_sha256": sha256_file(cap / "schedules/tunnel-schedule.json"),
                  "normal_schedule_sha256": sha256_file(cap / "schedules/normal-schedule.json"), "sessions": entries}
        write_json(cap / "capture-ledger.json", ledger)
        summary = {"schema": GATE_CAPTURE_SCHEMA, "gate_status": status, "evaluation_profile": eval_profile,
                   "profile_notice": notice, "run_id": man["run_id"],
                   "manifest_sha256": msha, "approval_sha256": asha,
                   "started_at_utc": "2027-01-02T01:00:00Z", "ended_at_utc": "2027-01-02T06:00:00Z", "final": True,
                   "schedules": {"tunnel": "schedules/tunnel-schedule.json", "normal": "schedules/normal-schedule.json"},
                   "features_path": "features/all.jsonl", "features_rows": len(entries), "features_sha256": sha256_file(feat_path),
                   "capture_ledger_sha256": sha256_file(cap / "capture-ledger.json"), "selected_blocks": {},
                   "host_load": {"anomaly_detected": False, "anomalies": []}, "preflight": {}}
        write_json(cap / "capture-summary.json", summary)
        return cap, ap, t, n

    def test_capture_validation_package_build_and_verify_small(self) -> None:
        cap, ap, t, n = self._make_capture_fixture()
        mp = self.tmp / "fixture-manifest.json"
        man = validate_gate_manifest(read_json(mp)); man.pop("_validated_projection", None)
        fake = {"ok": True, "corpus_tier": "test-small", "target_failures": [], "counts": {"tunnel": len(t["sessions"]), "normal": len(n["sessions"])}}
        with mock.patch("c1.package._validate_schedules_against_manifest", return_value=fake):
            val = validate_gate_capture(man, mp, ap, cap, CODE_ROOT, deploy_root=self.deploy)
            self.assertTrue(val["ok"]); self.assertEqual(val["sessions"], len(t["sessions"]) + len(n["sessions"]))
            self.assertEqual(val["host_load_anomalies"], 0)
            out = self.tmp / "gate-package"; key = "22" * 32
            with mock.patch.dict(sys.modules, self._fake_crypto()):
                rel = build_gate_packages(mp, ap, cap, out, CODE_ROOT, key, deploy_root=self.deploy)
                self.assertEqual(rel["gate_status"], GATE_PACKAGE_STATUS)
                self.assertNotEqual(rel["gate_status"], "C1_GATE")
                ver = verify_gate_package(out, mp, ap, CODE_ROOT, deploy_root=self.deploy, capture_dir=cap, custodian_key_hex=key)
                self.assertTrue(ver["ok"]); self.assertTrue(ver["capture_reverified"])
                self.assertTrue((out / "development-D/features.jsonl").is_file())
                self.assertTrue((out / "blind-B/features.jsonl").is_file())
                self.assertTrue((out / "custodian-only/holdout-labels.sealed.json").is_file())
                # Tamper package file -> verification fails.
                p = out / "schema.json" if (out / "schema.json").exists() else out / "PACKAGE-MANIFEST.json"
                saved = p.read_bytes(); p.write_bytes(saved + b"x")
                with self.assertRaises(C1Error):
                    verify_gate_package(out, mp, ap, CODE_ROOT, deploy_root=self.deploy, capture_dir=cap, custodian_key_hex=key)
                p.write_bytes(saved)
                # Tampered feature file binds to summary hash and fails capture validation.
                fp = cap / "features/all.jsonl"; savedf = fp.read_bytes(); fp.write_bytes(savedf + b"\n")
                with self.assertRaises(C1Error):
                    validate_gate_capture(man, mp, ap, cap, CODE_ROOT, deploy_root=self.deploy)
                fp.write_bytes(savedf)
            # Host-load anomaly makes capture invalid before any package claim.
            sp = cap / "capture-summary.json"; saved_s = read_json(sp)
            bad_s = copy.deepcopy(saved_s); bad_s["host_load"] = {"anomaly_detected": True, "anomalies": [{"kind": "cpu_busy_high"}]}
            write_json(sp, bad_s)
            with mock.patch("c1.package._validate_schedules_against_manifest", return_value=fake):
                with self.assertRaises(C1Error):
                    validate_gate_capture(man, mp, ap, cap, CODE_ROOT, deploy_root=self.deploy)
            write_json(sp, saved_s)

    def test_evaluate_model_emits_holdout_and_calibration_scores(self) -> None:
        from c1.model import evaluate_model, train_primary
        def feat(sid: str, tunnel: bool) -> dict:
            vals = [0.0] * len(FEATURE_NAMES)
            vals[0] = 100.0 if tunnel else 1.0
            row = {"session_id": sid, "extractor_version": "c1-shape-v1", "feature_names_sha256": FEATURE_NAMES_SHA256, "features": vals}
            validate_feature_row(row)
            return row
        dev_rows = []; cal_rows = []; blind_rows = []; meta = {}
        for i in range(30):
            r = feat(f"train-n-{i}", False); r.update({"label": "normal", "split": "train", "group_id": "NG-web", "round": i % 5})
            dev_rows.append(r)
        for i in range(30):
            r = feat(f"train-t-{i}", True); r.update({"label": "tunnel", "split": "train", "group_id": "TG-s2w1", "round": i % 5})
            dev_rows.append(r)
        for i in range(20):
            r = feat(f"cal-n-{i}", False); r.update({"label": "normal", "split": "calibration", "group_id": "NG-web", "round": 0})
            dev_rows.append(r); cal_rows.append(r)
        for i in range(10):
            r = feat(f"hold-n-{i}", False); blind_rows.append(r)
            meta[r["session_id"]] = {"kind": "normal", "label": "normal", "round": 5, "dev_group": "NG-web", "split": "holdout"}
        for i in range(10):
            r = feat(f"hold-t-{i}", True); blind_rows.append(r)
            meta[r["session_id"]] = {"kind": "tunnel", "label": "tunnel", "round": 5, "candidate": "S2", "workload": "W1", "split": "holdout"}
        d = self.tmp / "model-test"; d.mkdir()
        devp = d / "dev.jsonl"; blindp = d / "blind.jsonl"
        write_jsonl(devp, dev_rows); write_jsonl(blindp, blind_rows)
        model_dir = d / "model"
        meta_trained = train_primary(devp, model_dir, search_evals=1, seed=1, allow_fallback=True, n_folds=2, n_jobs=1)
        self.assertFalse(meta_trained["gate_eligible"])
        out = d / "eval"
        res = evaluate_model(model_dir, devp, blindp, meta, out, replicates=5, seed=1, enforce_minima=False, gate_requested=False)
        self.assertEqual(res["gate_status"], "NOT_A_GATE")
        holdout_scores = read_jsonl(out / "holdout-scores.jsonl")
        cal_scores = read_jsonl(out / "calibration-scores.jsonl")
        self.assertEqual({r["session_id"] for r in holdout_scores}, {r["session_id"] for r in blind_rows})
        self.assertEqual({r["session_id"] for r in cal_scores}, {r["session_id"] for r in cal_rows})
        self.assertTrue(all(set(r.keys()) == {"session_id", "score"} for r in cal_scores))


    def _fake_openssl(self, peer_host: str = "203.0.113.10", calls: list | None = None):
        def fake_must(argv, timeout=30.0, env=None, what=""):
            if calls is not None: calls.append(list(argv))
            self.assertEqual(argv[0], "fake-openssl")
            def arg(flag): return Path(argv[argv.index(flag) + 1])
            if argv[1] == "req" and "-x509" in argv:
                arg("-keyout").write_text("FAKE-CA-KEY\n", encoding="utf-8"); arg("-out").write_text("FAKE-ROOT\n", encoding="utf-8")
            elif argv[1] == "req":
                arg("-keyout").write_text("FAKE-LEAF-KEY\n", encoding="utf-8"); arg("-out").write_text("FAKE-CSR\n", encoding="utf-8")
            elif argv[1] == "x509" and "-req" in argv:
                arg("-out").write_text("FAKE-CERT\n", encoding="utf-8")
            elif argv[1] == "x509" and "-noout" in argv:
                san = f"X509v3 Subject Alternative Name:\n DNS:localhost, IP Address:127.0.0.1, IP Address:{peer_host}\n"
                return subprocess.CompletedProcess(argv, 0, stdout=san, stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return fake_must

    def test_hostname_placeholder_null_rejected_and_valid_hostname_accepted(self) -> None:
        cases = [(None, "missing/null"), ("", "placeholder"), ("TBD", "placeholder"), ("placeholder", "placeholder"), ("<hostname>", "placeholder"), ("localhost", "localhost"), ("bad host", "rfc-1123"), ("-bad.example", "rfc-1123")]
        for value, needle in cases:
            m = copy.deepcopy(self.man); m["platform"]["hostname"] = value
            with self.subTest(value=value):
                with self.assertRaises(C1Error) as cm:
                    validate_gate_manifest(m)
                self.assertIn(needle, str(cm.exception).lower())
        ok = copy.deepcopy(self.man); ok["platform"]["hostname"] = "c1-gate-host.example.org"
        validate_gate_manifest(ok)

    def test_peer_manifest_validation_negative_cases(self) -> None:
        cases = []
        def mut(label, fn):
            m = copy.deepcopy(self.man); fn(m); cases.append((label, m))
        mut("missing_peer", lambda m: m.pop("peer"))
        mut("peer_extra", lambda m: m["peer"].__setitem__("extra", "x"))
        mut("bind_loopback", lambda m: m["peer"].__setitem__("bind_host", "127.0.0.1"))
        mut("namespace_bad", lambda m: m["peer"].__setitem__("namespace", "BAD NS"))
        mut("namespace_collision", lambda m: m["peer"].__setitem__("namespace", "c1g-abc123"))
        mut("s2_server_unlisted", lambda m: m["peer"]["s2"].__setitem__("server_binary", "bin/not-listed"))
        mut("s2_port_target", lambda m: m["peer"]["s2"].__setitem__("listener_port", 18443))
        mut("s2_port_u2", lambda m: m["peer"]["s2"].__setitem__("listener_port", 19444))
        mut("s2_client_cfg_not_in_launch", lambda m: m["peer"]["s2"].__setitem__("client_config", "config/other.json"))
        mut("s2_root_cert_not_in_launch", lambda m: m["peer"]["s2"].__setitem__("root_cert", "config/other-root.pem"))
        mut("s2_generated_path_is_artifact", lambda m: m["peer"]["s2"].__setitem__("server_config", "bin/s2-server"))
        mut("s2_token_literal", lambda m: m["candidates"]["S2"]["env"].__setitem__("LINGRAN_C1_TOKEN", "literal-secret"))
        mut("u2_server_unlisted", lambda m: m["peer"]["u2"].__setitem__("server_binary", "bin/other-u2-server"))
        mut("u2_client_cfg_not_in_launch", lambda m: m["peer"]["u2"].__setitem__("client_config", "config/other-u2.toml"))
        mut("u2_password_env_missing", lambda m: m["peer"]["u2"].__setitem__("password_env", "OTHER_PASSWORD"))
        mut("u2_tun_addr_bad", lambda m: m["peer"]["u2"].__setitem__("tun_addr", "not-an-ip"))
        mut("u2_tun_name_bad", lambda m: m["peer"]["u2"].__setitem__("tun_name", "bad tun!"))
        for label, m in cases:
            with self.subTest(label=label):
                with self.assertRaises(C1Error):
                    validate_gate_manifest(m)
        with_ns = copy.deepcopy(self.man); with_ns["peer"]["namespace"] = "c1-peer"; with_ns["peer"]["bind_host"] = "203.0.113.10"
        validate_gate_manifest(with_ns)

    def test_smoke_manifest_allows_unmeasured_draft_but_gate_manifest_rejects(self) -> None:
        draft = copy.deepcopy(self.man)
        draft["budget"] = {}; draft["custodian"] = {"name": None}; draft["red_team"] = None
        draft["window_request"] = None; draft["approval_request"] = None
        validate_gate_smoke_manifest(draft)
        with self.assertRaises(C1Error):
            validate_gate_manifest(draft)
        with mock.patch.object(py_platform, "system", return_value="Windows"):
            mp = self.tmp / "smoke-manifest.json"; write_json(mp, self.man)
            out = self.tmp / "smoke-out"
            with self.assertRaises(C1Error) as cm:
                run_gate_smoke(mp, self.deploy, out, CODE_ROOT, sessions_per_profile=3)
            self.assertIn("requires linux", str(cm.exception).lower())
            self.assertFalse(out.exists())

    def test_gate_peer_asset_generation_configs_pki_and_cleanup(self) -> None:
        calls: list = []
        with mock.patch("c1.gate._must", side_effect=self._fake_openssl(calls=calls)):
            assets = _generate_peer_assets(self.man, self.deploy, openssl_bin="fake-openssl")
            self.assertGreaterEqual(len(calls), 4)
            s2_cfg = read_json(self.deploy / "config/s2-server.json")
            self.assertEqual(s2_cfg["listeners"][0]["port"], _s2_cover_listener_port(self.man))
            self.assertNotEqual(s2_cfg["listeners"][0]["port"], s2_cfg["quicStream"]["port"])
            self.assertNotIn(s2_cfg["listeners"][0]["port"], {18443, 18444, 19444})
            self.assertEqual(s2_cfg["quicStream"]["profile"], "streamCoreV1")
            self.assertIs(s2_cfg["quicStream"]["tcpFallback"], True)
            self.assertNotIn("http3Exit", json.dumps(s2_cfg))
            self.assertEqual(s2_cfg["quicStream"]["allow"], [{"cidr": "203.0.113.10/32", "ports": [18443]}])
            self.assertEqual(s2_cfg["certificate"]["privateKey"]["path"], str((self.deploy / "runtime/pki/key.pem").resolve()))
            self.assertEqual(s2_cfg["quicStream"]["tokenStoreDirectory"], str((self.deploy / "runtime/s2-tokens").resolve()))
            cli_cfg = read_json(self.deploy / "config/s2-client.json")
            self.assertEqual(cli_cfg["nodes"][0]["endpoint"], "https://203.0.113.10:19443/")
            self.assertEqual(cli_cfg["nodes"][0]["credential"], {"kind": "environment", "name": "LINGRAN_C1_TOKEN"})
            self.assertEqual(cli_cfg["localProxy"]["port"], 1080)
            self.assertEqual(cli_cfg["quicStream"], {"profile": "streamCoreV1", "tcpFallback": True})
            self.assertNotIn("u2Look", json.dumps(cli_cfg))
            u2_toml = (self.deploy / "config/u2-yamabiko.toml").read_text(encoding="utf-8")
            self.assertIn('exits = ["c1=203.0.113.10:19444"]', u2_toml)
            self.assertIn('socks-listen = "127.0.0.1:1080"', u2_toml)
            self.assertEqual((self.deploy / "config/root.pem").read_text(encoding="utf-8"), (self.deploy / "runtime/pki/root.pem").read_text(encoding="utf-8"))
            self.assertTrue((self.deploy / "runtime/pki/key.pem").is_file())
            self.assertFalse((self.deploy / "runtime/pki/ca-key.pem").exists())
            self.assertEqual(set(assets["files"]), {"config/root.pem", "config/s2-server.json", "config/s2-client.json", "config/u2-yamabiko.toml"})
            self.assertEqual(assets["files"]["config/s2-client.json"]["sha256"], sha256_file(self.deploy / "config/s2-client.json"))
            with self.assertRaises(C1Error):
                _generate_peer_assets(self.man, self.deploy, openssl_bin="fake-openssl")
        cleanup = _cleanup_generated_paths(self.deploy, assets["created_files"], assets["created_dirs"], [assets["pki_dir"]])
        self.assertEqual(cleanup["errors"], [])
        self.assertFalse((self.deploy / "config").exists())
        self.assertFalse((self.deploy / "runtime").exists())
        self.assertTrue((self.deploy / "bin/s2-cli").is_file())

    def test_s2_token_issue_parses_and_redacts_failure(self) -> None:
        ok = subprocess.CompletedProcess([], 0, stdout="info\ntoken: secret-token-value\ndone\n", stderr="")
        with mock.patch("c1.gate._run", return_value=ok) as mrun:
            token, meta = _issue_s2_token(self.man, self.deploy, self.deploy / "runtime/s2-tokens")
            self.assertEqual(token, "secret-token-value")
            self.assertNotIn("secret-token-value", json.dumps(meta))
            argv = mrun.call_args.args[0]
            self.assertIn("token", argv); self.assertIn("issue", argv)
        bad = subprocess.CompletedProcess([], 1, stdout="secret-token-value", stderr="secret-token-value")
        with mock.patch("c1.gate._run", return_value=bad):
            with self.assertRaises(C1Error) as cm:
                _issue_s2_token(self.man, self.deploy, self.deploy / "runtime/s2-tokens")
            self.assertNotIn("secret-token-value", str(cm.exception))
        no_line = subprocess.CompletedProcess([], 0, stdout="secret-token-value-without-prefix\n", stderr="")
        with mock.patch("c1.gate._run", return_value=no_line):
            with self.assertRaises(C1Error) as cm:
                _issue_s2_token(self.man, self.deploy, self.deploy / "runtime/s2-tokens")
            self.assertNotIn("secret-token-value", str(cm.exception))

    def test_runtime_candidate_env_uses_peer_secret_overrides(self) -> None:
        # privacy-scan: allow-next-line secret.assignment reason="Fixture env name describes a token reference; its value is an ENV placeholder, not a credential"
        cfg = {"env": {"LINGRAN_C1_TOKEN": "ENV:LINGRAN_C1_TOKEN"}}
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LINGRAN_C1_TOKEN", None)
            with self.assertRaises(C1Error):
                _resolved_candidate_env(cfg)
            # privacy-scan: allow-next-line secret.assignment reason="Synthetic issued-token fixture value for an environment override test; not a real credential"
            env = _resolved_candidate_env(cfg, {"LINGRAN_C1_TOKEN": "issued-token"})
            self.assertEqual(env["LINGRAN_C1_TOKEN"], "issued-token")
            env2 = _resolved_candidate_env({"env": {}}, {"EXTRA_SECRET": "v"})
            self.assertEqual(env2["EXTRA_SECRET"], "v")

    def test_peer_runtime_readiness_secrets_and_cleanup(self) -> None:
        capture = self.tmp / "peer-capture"; capture.mkdir()
        rt = _PeerRuntime(copy.deepcopy(self.man), self.deploy, capture); rt.openssl_bin = "fake-openssl"
        spawned = []
        class FakeProc:
            def __init__(self, name, log_path):
                self.name = name; self.log_path = Path(log_path); self.stopped = False
                self.proc = types.SimpleNamespace(pid=4000 + len(spawned), poll=lambda: None)
            def alive(self): return not self.stopped
            def stop(self, timeout=5.0):
                self.stopped = True; return 0
        def fake_spawn(name, argv, log_name, env=None, cwd=None):
            log_path = Path(rt.capture_dir) / "logs" / log_name; log_path.parent.mkdir(parents=True, exist_ok=True)
            if name == "target":
                ready = Path(argv[argv.index("--ready-file") + 1]); ready.parent.mkdir(parents=True, exist_ok=True)
                write_json(ready, {"pid": 111, "tcp_port": 18443, "udp_port": 18444})
                log_path.write_text("READY token=token-secret-X\n", encoding="utf-8")
            elif name == "u2-server":
                log_path.write_text("READY password=" + str((env or {}).get("TSUBASA_PASSWORD", "")) + "\n", encoding="utf-8")
            else:
                log_path.write_text("serve: listening\nprofile: streamCoreV1\nstreamcore: alpn=ts1-streamcore/1 tls=TLS 1.3\ntcp-fallback: carrier=T1/TLS-TCP alpn=ts1-tls-tcp/1\n", encoding="utf-8")
            fp = FakeProc(name, log_path); spawned.append((name, fp)); rt.procs.append((name, fp)); return fp
        rt._spawn = fake_spawn
        token_meta = {"token_issued": True, "token_value_recorded": False, "store_path": "runtime/s2-tokens"}
        with mock.patch("c1.gate._must", side_effect=self._fake_openssl()), \
             mock.patch("c1.gate._issue_s2_token", return_value=("token-secret-X", token_meta)), \
             mock.patch("c1.gate._probe_tcp_ready", return_value=True), \
             mock.patch("c1.gate._probe_udp_ready", return_value=True), \
             mock.patch("c1.gate._wait_log_regex", return_value=True), \
             mock.patch("c1.gate._wait_peer_udp_bound", return_value=True), \
             mock.patch("c1.gate._wait_peer_tcp_bound", return_value=True):
            rt.start()
        self.assertTrue(rt.status()["ready"])
        self.assertEqual(set(rt.readiness), {"target", "s2", "u2"})
        self.assertTrue(rt.readiness["s2"]["tcp_fallback_bound"])
        # privacy-scan: allow-next-line secret.assignment reason="Synthetic fake token fixture value used only in offline unit tests; not a credential"
        self.assertEqual(rt.candidate_env("S2"), {"LINGRAN_C1_TOKEN": "token-secret-X"})
        u2_env = rt.candidate_env("U2"); self.assertEqual(set(u2_env), {"TSUBASA_PASSWORD"}); self.assertTrue(u2_env["TSUBASA_PASSWORD"])
        self.assertNotIn("token-secret-X", json.dumps(rt.status()))
        self.assertNotIn(u2_env["TSUBASA_PASSWORD"], json.dumps(rt.status()))
        cleanup = rt.stop(); self.assertTrue(all(p.stopped for _, p in spawned))
        self.assertTrue(cleanup["ok"]); self.assertEqual(cleanup["errors"], [])
        self.assertTrue(cleanup["all_processes_stopped"]); self.assertEqual(cleanup["processes_remaining"], 0)
        self.assertTrue(_peer_stop_cleanup_ok(cleanup))
        self.assertFalse(rt.status()["ready"])
        self.assertTrue(rt.status()["stop"]["ok"])
        self.assertGreaterEqual(cleanup["log_secret_redaction"]["occurrences_redacted"], 2)
        for f in Path(capture / "logs").glob("*.log"):
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("token-secret-X", text); self.assertNotIn(u2_env["TSUBASA_PASSWORD"], text)
        self.assertEqual(cleanup["generated_cleanup"]["errors"], [])
        self.assertEqual(cleanup["generated_cleanup"]["remaining"], [])
        self.assertFalse((self.deploy / "config").exists()); self.assertFalse((self.deploy / "runtime").exists())
        self.assertEqual(rt.stop(), cleanup)

    def test_peer_runtime_start_failure_redacts_logs_and_removes_generated_files(self) -> None:
        deploy = self.tmp / "deploy-fail"; man = make_manifest(deploy)
        capture = self.tmp / "peer-fail-cap"; capture.mkdir()
        rt = _PeerRuntime(man, deploy, capture); rt.openssl_bin = "fake-openssl"
        def fake_issue(_man, _deploy, store):
            (Path(store) / "issued-token.txt").write_text("token-secret-Y\n", encoding="utf-8")
            return "token-secret-Y", {"token_issued": True, "token_value_recorded": False, "store_path": str(store)}
        def fail_target():
            logs = Path(rt.capture_dir) / "logs"; logs.mkdir(parents=True, exist_ok=True)
            (logs / "peer-target.log").write_text("starting token=token-secret-Y\n", encoding="utf-8")
            raise C1Error("simulated peer target readiness failure")
        rt._start_target = fail_target
        with mock.patch("c1.gate._must", side_effect=self._fake_openssl()), \
             mock.patch("c1.gate._issue_s2_token", side_effect=fake_issue):
            with self.assertRaises(C1Error) as cm:
                rt.start()
        self.assertIn("simulated peer target readiness failure", str(cm.exception))
        st = rt.status(); self.assertFalse(st["ready"])
        cleanup = st["stop"]
        self.assertGreaterEqual(cleanup["log_secret_redaction"]["occurrences_redacted"], 1)
        self.assertNotIn("token-secret-Y", (capture / "logs/peer-target.log").read_text(encoding="utf-8"))
        self.assertFalse((deploy / "config").exists()); self.assertFalse((deploy / "runtime").exists())
        self.assertFalse(list(deploy.rglob("*.pem")))

    def test_smoke_aggregation_requires_all_profiles_and_cells(self) -> None:
        records = []
        for pi, profile in enumerate(NORMAL_PROFILES):
            for j in range(3):
                records.append({"session_id": f"smoke-normal-{profile}-{j}", "kind": "normal", "profile": profile, "ok": True,
                                "worker": {"bytes_total": 1000 * (pi + 1) + j}})
        for wi, w in enumerate(WORKLOADS):
            for ci, cand in enumerate(("S2", "U2")):
                records.append({"session_id": f"smoke-tunnel-{cand}-{w}", "kind": "tunnel", "candidate": cand, "workload": w, "ok": True,
                                "worker": {"bytes_sent": 100 + wi, "bytes_received": 200 + wi + 50 * ci, "bytes_total": 300 + 2 * wi + 50 * ci}})
        agg = _aggregate_smoke_measurements(records, 3)
        self.assertEqual(agg["measured_profile_bytes"], {p: 1000 * (i + 1) + 2 for i, p in enumerate(NORMAL_PROFILES)})
        self.assertEqual(agg["measured_tunnel_bytes"]["W1"], 300 + 2 * 0 + 50)
        self.assertEqual(agg["normal_stats"]["web"]["n"], 3)
        self.assertEqual(set(agg["tunnel_stats"]["W6"]), {"S2", "U2"})
        bad = [r for r in records if not (r["kind"] == "tunnel" and r.get("candidate") == "U2" and r.get("workload") == "W1")]
        with self.assertRaises(C1Error):
            _aggregate_smoke_measurements(bad, 3)
        with self.assertRaises(C1Error):
            _aggregate_smoke_measurements(records, 4)

    def test_peer_namespace_target_probes_execute_inside_namespace(self) -> None:
        m = copy.deepcopy(self.man); m["peer"]["namespace"] = "c1-peer"; m["peer"]["bind_host"] = "203.0.113.10"
        calls: list[list[str]] = []
        def fake_run(argv, timeout=30.0, env=None):
            calls.append(list(argv)); return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        with mock.patch("c1.gate._run", side_effect=fake_run), \
             mock.patch("c1.gate._probe_tcp_ready", side_effect=AssertionError("host TCP probe must not run in namespace mode")), \
             mock.patch("c1.gate._probe_udp_ready", side_effect=AssertionError("host UDP probe must not run in namespace mode")):
            self.assertTrue(_peer_probe_tcp_ready(m, "203.0.113.10", 18443))
            self.assertTrue(_peer_probe_udp_ready(m, "203.0.113.10", 18444))
        self.assertEqual(len(calls), 2)
        for argv in calls:
            self.assertEqual(argv[:4], ["ip", "netns", "exec", "c1-peer"])
            self.assertEqual(argv[4], sys.executable)
            self.assertEqual(argv[5], "-c")
            self.assertIn("socket", argv[6])
        with mock.patch("c1.gate._run", return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="")):
            self.assertFalse(_peer_probe_tcp_ready(m, "203.0.113.10", 18443))
            self.assertFalse(_peer_probe_udp_ready(m, "203.0.113.10", 18444))
        with mock.patch("c1.gate._probe_tcp_ready", return_value=True) as ht, \
             mock.patch("c1.gate._probe_udp_ready", return_value=True) as hu:
            self.assertTrue(_peer_probe_tcp_ready(self.man, "203.0.113.10", 18443))
            self.assertTrue(_peer_probe_udp_ready(self.man, "203.0.113.10", 18444))
            ht.assert_called_once(); hu.assert_called_once()
        capture = self.tmp / "ns-probe-capture"; capture.mkdir()
        rt = _PeerRuntime(m, self.deploy, capture)
        class FakeTargetProc:
            def __init__(self): self.proc = types.SimpleNamespace(pid=7001); self.log_path = capture / "peer/target.log"
            def alive(self): return True
        def fake_spawn(name, argv, log_name, env=None, cwd=None):
            ready = Path(argv[argv.index("--ready-file") + 1])
            write_json(ready, {"pid": 222, "tcp_port": 18443, "udp_port": 18444})
            return FakeTargetProc()
        rt._spawn = fake_spawn
        ns_calls: list[list[str]] = []
        def fake_run2(argv, timeout=30.0, env=None):
            ns_calls.append(list(argv)); return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        with mock.patch("c1.gate._run", side_effect=fake_run2), \
             mock.patch("c1.gate._probe_tcp_ready", side_effect=AssertionError("host TCP probe must not run in namespace mode")), \
             mock.patch("c1.gate._probe_udp_ready", side_effect=AssertionError("host UDP probe must not run in namespace mode")):
            rt._start_target()
        self.assertEqual([c[:4] for c in ns_calls], [["ip", "netns", "exec", "c1-peer"]] * 2)
        self.assertTrue(rt.readiness["target"]["tcp_probe_ok"])
        self.assertTrue(rt.readiness["target"]["udp_echo_probe_ok"])

    @staticmethod
    def _fake_gate_session(man, row, ip, out_dir, ctx, peer_runtime=None):
        return {"session_id": row["session_id"], "kind": row["kind"], "profile": row.get("profile"),
                "candidate": row.get("candidate"), "workload": row.get("workload"), "ok": True, "failure_class": None, "errors": [],
                "evaluation_profile": man.get("evaluation_profile", "standard"),
                "worker": {"bytes_total": 1234}, "_feature_row": {"session_id": row["session_id"], "dummy": 1}}

    @staticmethod
    def _fake_peer_start(self_rt):
        self_rt.assets = {"files": {}, "pki": {}, "created_files": [], "created_dirs": [], "pki_dir": None}
        self_rt.readiness = {"target": {"tcp_probe_ok": True}, "s2": {"udp_bound": True}, "u2": {"udp_bound": True}}
        return self_rt

    def _write_capture_inputs(self, name: str, *, low_spec: bool = False, ci_small: bool = False) -> tuple[Path, Path, Path, dict]:
        man = copy.deepcopy(self.man)
        man["runtime"]["output_root"] = str((self.tmp / f"results-{name}").resolve())
        if low_spec:
            man["evaluation_profile"] = "low-spec"
            man["runtime"]["host_load_policy"] = host_load_limits(int(man["platform"]["cpu_count"]), "low-spec")
        if ci_small:
            man["evaluation_profile"] = "ci-small"
            man["normal"]["total"] = 3000
            man["tunnel"]["per_cell_per_round"] = 2
            man["runtime"]["host_load_policy"] = host_load_limits(int(man["platform"]["cpu_count"]), "ci-small")
        mp = self.tmp / f"manifest-{name}.json"; write_json(mp, man)
        ap = self.tmp / f"approval-{name}.json"
        write_json(ap, {"granted_window_utc": {"start": "2026-12-31T00:00:00Z", "end": "2027-01-03T00:00:00Z"}})
        pdir = self.tmp / f"plan-{name}"
        t = {"sessions": [{"session_id": "tunnel-row-1", "kind": "tunnel", "candidate": "S2", "workload": "W1", "round": 0,
                           "order_in_block": 0, "split": "train", "dev_group": "TG-test", "capture_seed": 1}]}
        n = {"sessions": [{"session_id": "normal-row-1", "kind": "normal", "profile": "web", "round": 0,
                           "order_in_block": 0, "split": "train", "dev_group": "NG-test", "capture_seed": 2}]}
        write_json(pdir / "schedules" / "tunnel-schedule.json", t)
        write_json(pdir / "schedules" / "normal-schedule.json", n)
        write_json(pdir / "GATE-PLAN.json", {
            "schema": GATE_PLAN_SCHEMA, "manifest_sha256": sha256_file(mp),
            "evaluation_profile": "low-spec" if low_spec else "ci-small" if ci_small else "standard",
            "tunnel_schedule_sha256": sha256_file(pdir / "schedules" / "tunnel-schedule.json"),
            "normal_schedule_sha256": sha256_file(pdir / "schedules" / "normal-schedule.json")})
        return mp, ap, pdir, man

    def _capture_environment(self, name: str, *, fail_session=False, cleanup_result=None, stop_raises=False, low_spec: bool = False, ci_small: bool = False):
        mp, ap, pdir, man = self._write_capture_inputs(name, low_spec=low_spec, ci_small=ci_small)
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch("c1.gate.validate_gate_manifest", side_effect=lambda m: copy.deepcopy(m)))
        stack.enter_context(mock.patch("c1.gate.preflight_gate", return_value={"ok": True}))
        stack.enter_context(mock.patch("c1.package._validate_schedules_against_manifest", return_value={"ok": True}))
        stack.enter_context(mock.patch("c1.gate.schedule_minima_failures", return_value=[]))
        stack.enter_context(mock.patch("c1.gate._load_monitor", return_value=object()))
        stack.enter_context(mock.patch("c1.gate._finish_load", return_value={"anomaly_detected": False, "anomalies": []}))
        stack.enter_context(mock.patch.object(_PeerRuntime, "start", self._fake_peer_start))
        if cleanup_result is not None:
            stack.enter_context(mock.patch("c1.gate._cleanup_generated_paths", return_value=cleanup_result))
        if stop_raises:
            def raising_stop(self_rt):
                raise RuntimeError("simulated peer stop exception")
            stack.enter_context(mock.patch.object(_PeerRuntime, "stop", raising_stop))
        if fail_session:
            def bad_session(*a, **kw):
                raise RuntimeError("simulated capture session failure")
            stack.enter_context(mock.patch("c1.gate._run_one_gate_session", side_effect=bad_session))
        else:
            stack.enter_context(mock.patch("c1.gate._run_one_gate_session", side_effect=self._fake_gate_session))
        return stack, mp, ap, pdir, man

    def test_run_gate_capture_peer_lifecycle_success_uses_live_readiness(self) -> None:
        stack, mp, ap, pdir, man = self._capture_environment("lifecycle-ok")
        with stack:
            res = run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        cap = Path(res["capture_dir"]); summary = read_json(cap / "capture-summary.json")
        self.assertEqual(res["gate_status"], GATE_CAPTURE_STATUS)
        self.assertTrue(summary["final"]); self.assertEqual(summary["features_rows"], 2)
        self.assertFalse(summary["peer"]["ready"])
        self.assertTrue(summary["peer"]["ready_before_stop"])
        self.assertEqual(set(summary["peer"]["live_readiness"]), {"target", "s2", "u2"})
        self.assertTrue(summary["peer"]["stop"]["ok"])
        self.assertTrue(_peer_stop_cleanup_ok(summary["peer"]["stop"]))
        self.assertEqual(len(read_json(cap / "capture-ledger.json")["sessions"]), 2)
        peer_doc = read_json(cap / "peer-orchestration.json")
        self.assertFalse(peer_doc["ready"]); self.assertTrue(peer_doc["ready_before_stop"])
        self.assertEqual(peer_doc["stop"]["errors"], [])

    def test_run_gate_capture_failures_write_fail_closed_summary(self) -> None:
        stack, mp, ap, pdir, man = self._capture_environment("session-fail", fail_session=True)
        with stack:
            with self.assertRaises(RuntimeError) as cm:
                run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertIn("simulated capture session failure", str(cm.exception))
        cap = Path(man["runtime"]["output_root"]) / "capture"
        summary = read_json(cap / "capture-summary.json")
        self.assertFalse(summary["final"]); self.assertEqual(summary["reason"], "capture_failed_fail_closed")
        self.assertIn("simulated capture session failure", summary["error"])
        self.assertFalse(summary["peer"]["ready_before_stop"]); self.assertTrue(summary["peer"]["stop"]["ok"])
        self.assertFalse((cap / "capture-ledger.json").exists())

        bad = {"removed": [], "errors": ["simulated cleanup failure"], "remaining": ["config/root.pem"]}
        stack, mp, ap, pdir, man = self._capture_environment("cleanup-fail", cleanup_result=bad)
        with stack:
            with self.assertRaises(C1Error) as cm:
                run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertIn("cleanup failed", str(cm.exception))
        cap = Path(man["runtime"]["output_root"]) / "capture"
        summary = read_json(cap / "capture-summary.json")
        self.assertFalse(summary["final"]); self.assertIn("cleanup failed", summary["error"])
        self.assertTrue(summary["peer"]["ready_before_stop"])
        self.assertFalse(summary["peer"]["stop"]["ok"])
        self.assertIn("simulated cleanup failure", summary["peer"]["stop"]["errors"])
        self.assertFalse((cap / "capture-ledger.json").exists())

        stack, mp, ap, pdir, man = self._capture_environment("stop-raise", stop_raises=True)
        with stack:
            with self.assertRaises(C1Error) as cm:
                run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertIn("simulated peer stop exception", str(cm.exception))
        cap = Path(man["runtime"]["output_root"]) / "capture"
        summary = read_json(cap / "capture-summary.json")
        self.assertFalse(summary["final"]); self.assertIn("simulated peer stop exception", summary["error"])
        self.assertFalse(summary["peer"]["stop"]["ok"])
        self.assertFalse((cap / "capture-ledger.json").exists())

    def test_run_gate_capture_rejects_inconsistent_schedule_plan_before_peer_start(self) -> None:
        mp, ap, pdir, man = self._write_capture_inputs("bad-schedule")
        out_root = Path(man["runtime"]["output_root"])
        with mock.patch("c1.gate.validate_gate_manifest", side_effect=lambda m: copy.deepcopy(m)), \
             mock.patch("c1.gate.preflight_gate", return_value={"ok": True}), \
             mock.patch.object(_PeerRuntime, "start", side_effect=AssertionError("peer must not start for an inconsistent schedule plan")):
            with self.assertRaisesRegex(C1Error, "schedule run_id mismatch"):
                run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertFalse(out_root.exists(), "output_root must not be created before schedule structure validation")

    def test_whole_block_retry_uses_attempt_scoped_session_artifacts(self) -> None:
        """Regression: an infra retry must not collide with attempt-1 logs/results or read stale evidence."""
        out = self.tmp / "retry-capture"; out.mkdir()
        man = copy.deepcopy(self.man); man["capture"]["post_worker_drain_s"] = 0.0
        sid = "sid-" + "a" * 32
        row = {"session_id": sid, "kind": "normal", "profile": "web", "round": 0,
               "order_in_block": 0, "split": "train", "dev_group": "NG-test", "capture_seed": 7,
               "candidate": None, "workload": None, "label": "normal"}

        class FakeTopology:
            def __init__(self, tag, client_ip, prefix_len, gateway_ip, uplink):
                if not re.fullmatch(r"[a-z0-9]{2,10}", tag):
                    raise C1Error("invalid macvlan session tag")
                self.ns = "c1-test-ns"; self.iface = "c1-test-if"
            def setup(self): pass
            def teardown(self): return {"errors": [], "remaining": []}

        proc_state = {"write_result": True, "rc": 0}

        class FakeProc:
            """Mirror _ManagedProc's exclusive log creation; optionally write the worker result."""
            def __init__(self, argv, log_path, env=None, cwd=None):
                self.argv = list(argv); self.log_path = Path(log_path); self._f = None; self.rc = None
            def start(self):
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                self._f = open(self.log_path, "xb")
                self._f.write(b"fake worker\n"); self._f.flush()
                if proc_state["write_result"]:
                    write_json(Path(self.argv[self.argv.index("--out") + 1]), {
                        "completed": True, "integrity_ok": True, "errors": [], "timed_out": False,
                        "bytes_sent": 111, "bytes_received": 222, "bytes_total": 333})
                self.rc = int(proc_state["rc"])
                return self
            def alive(self): return False
            def wait(self, timeout): return self.rc
            def stop(self, timeout=5.0):
                if self._f is not None:
                    self._f.close(); self._f = None
                return self.rc

        def fake_start_tcpdump(ns, iface, bpf, pcap_path, tcpdump_bin, snaplen, buffer_kib):
            pcap_path.parent.mkdir(parents=True, exist_ok=True); pcap_path.write_bytes(b"fake-pcap")
            return types.SimpleNamespace(pid=1)

        def run_attempt(attempt: int) -> dict:
            with mock.patch("c1.gate.MacvlanClient", FakeTopology), \
                 mock.patch("c1.gate._start_tcpdump", side_effect=fake_start_tcpdump), \
                 mock.patch("c1.gate._stop_tcpdump", return_value={"exit_code": 0, "stdout": "", "stderr": ""}), \
                 mock.patch("c1.gate.parse_tcpdump_summary", return_value={"packets_captured": 2, "packets_received_by_filter": 2, "packets_dropped_by_kernel": 0}), \
                 mock.patch("c1.gate.shape_records_from_pcap_file", return_value={"records": [{"t_us": 1}], "stats": {"packets_matched": 2, "packets_skipped": 0, "non_ip_packets": 0, "ip_mismatched_packets": 0}}), \
                 mock.patch("c1.gate.extract_raw_file", return_value={"session_id": sid, "feature": "smoke"}), \
                 mock.patch("c1.gate.validate_feature_row"), \
                 mock.patch("c1.gate._ManagedProc", FakeProc), \
                 mock.patch("c1.gate.time.sleep"):
                return _run_one_gate_session(man, row, "10.20.0.11", out, {"attempt": attempt})

        for attempt in (1, 2):
            rec = run_attempt(attempt)
            self.assertTrue(rec["ok"], rec["errors"])
            self.assertIsNone(rec["failure_class"])
            self.assertEqual(rec["worker"]["bytes_total"], 333)
            self.assertEqual(rec["worker"]["worker_rc"], 0)
            self.assertTrue((out / "logs" / f"worker-{sid}-a{attempt}.log").is_file())
            self.assertTrue((out / "worker-results" / f"{sid}-a{attempt}.json").is_file())
            self.assertTrue((out / "raw-shape" / f"{sid}-a{attempt}.jsonl").is_file())
        # Attempt 3 writes no worker result: it must not be reported with attempt 2's worker evidence.
        proc_state["write_result"] = False; proc_state["rc"] = 3
        bad = run_attempt(3)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["failure_class"], "infra")
        self.assertFalse(bad["worker"]["completed"])
        self.assertEqual(bad["worker"]["bytes_total"], 0)
        self.assertEqual(bad["worker"]["worker_rc"], 3)

    def _smoke_environment(self, name: str, *, cleanup_result=None, stop_raises=False, low_spec: bool = False, ci_small: bool = False, root_free_bytes: int = 10 ** 12):
        deploy = self.tmp / f"smoke-deploy-{name}"; man = make_manifest(deploy)
        man["runtime"]["deploy_root"] = str(deploy.resolve())
        man["runtime"]["output_root"] = str((deploy / "results").resolve())
        if low_spec:
            man["evaluation_profile"] = "low-spec"
            man["runtime"]["host_load_policy"] = host_load_limits(int(man["platform"]["cpu_count"]), "low-spec")
        if ci_small:
            man["evaluation_profile"] = "ci-small"
            man["normal"]["total"] = 3000
            man["tunnel"]["per_cell_per_round"] = 2
            man["runtime"]["host_load_policy"] = host_load_limits(int(man["platform"]["cpu_count"]), "ci-small")
        mp = self.tmp / f"smoke-manifest-{name}.json"; write_json(mp, man)
        out = deploy / f"smoke-out-{name}"
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch("c1.gate.validate_gate_smoke_manifest", side_effect=lambda m: copy.deepcopy(m)))
        stack.enter_context(mock.patch.object(py_platform, "system", return_value="Linux"))
        stack.enter_context(mock.patch.object(py_platform, "machine", return_value="x86_64"))
        stack.enter_context(mock.patch("c1.gate.os.geteuid", create=True, return_value=0))
        stack.enter_context(mock.patch("c1.gate.verify_gate_code_freeze", return_value={"ok": True}))
        stack.enter_context(mock.patch("c1.gate.verify_gate_artifacts", return_value={"ok": True}))
        stack.enter_context(mock.patch("c1.pilot.host_snapshot", return_value={"hostname": "c1-gate-host", "ncpu": 4, "root_disk": {"free_bytes": root_free_bytes}}))
        stack.enter_context(mock.patch("c1.gate.preflight_ncpu_matches", return_value=True))
        stack.enter_context(mock.patch("c1.gate.evaluate_host_load_baseline", return_value={"anomalies": []}))
        stack.enter_context(mock.patch("c1.gate._load_monitor", return_value=object()))
        stack.enter_context(mock.patch("c1.gate._finish_load", return_value={"anomaly_detected": False, "anomalies": []}))
        stack.enter_context(mock.patch("c1.gate._run_one_gate_session", side_effect=self._fake_gate_session))
        stack.enter_context(mock.patch.object(_PeerRuntime, "start", self._fake_peer_start))
        if cleanup_result is not None:
            stack.enter_context(mock.patch("c1.gate._cleanup_generated_paths", return_value=cleanup_result))
        if stop_raises:
            def raising_stop(self_rt):
                raise RuntimeError("simulated smoke stop exception")
            stack.enter_context(mock.patch.object(_PeerRuntime, "stop", raising_stop))
        return stack, mp, deploy, out

    def test_smoke_success_requires_peer_cleanup_and_fails_closed(self) -> None:
        stack, mp, deploy, out = self._smoke_environment("ok")
        with stack:
            res = run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertTrue(res["final"]); self.assertTrue(res["all_sessions_ok"])
        self.assertEqual(res["gate_status"], GATE_SMOKE_STATUS)
        self.assertTrue(res["peer_orchestration"]["stop"]["ok"])
        self.assertTrue(read_json(out / "gate-smoke-measurements.json")["final"])
        self.assertFalse((out / "gate-smoke-error.json").exists())

        bad = {"removed": [], "errors": ["simulated smoke cleanup failure"], "remaining": ["config/root.pem"]}
        stack, mp, deploy, out = self._smoke_environment("cleanup-fail", cleanup_result=bad)
        with stack:
            with self.assertRaises(C1Error) as cm:
                run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertIn("cleanup failed", str(cm.exception))
        self.assertFalse((out / "gate-smoke-measurements.json").exists())
        err = read_json(out / "gate-smoke-error.json")
        self.assertFalse(err["final"]); self.assertIn("cleanup failed", err["reason"])
        self.assertFalse(read_json(out / "peer-orchestration.json")["stop"]["ok"])

        stack, mp, deploy, out = self._smoke_environment("stop-raise", stop_raises=True)
        with stack:
            with self.assertRaises(C1Error) as cm:
                run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertIn("simulated smoke stop exception", str(cm.exception))
        self.assertFalse((out / "gate-smoke-measurements.json").exists())
        err = read_json(out / "gate-smoke-error.json")
        self.assertFalse(err["final"]); self.assertIn("simulated smoke stop exception", err["reason"])


    def test_low_spec_manifest_and_plan_are_distinct_non_original_c1(self) -> None:
        low = copy.deepcopy(self.man)
        low["evaluation_profile"] = "low-spec"
        low["platform"]["cpu_count"] = 2
        low["runtime"]["host_load_policy"] = host_load_limits(2, "low-spec")
        validated = validate_gate_manifest(low)
        projection = validated.pop("_validated_projection")
        self.assertEqual(projection["tunnel_sessions"], 720)
        standard = copy.deepcopy(low); standard.pop("evaluation_profile")
        standard["runtime"]["host_load_policy"] = host_load_limits(2)
        with self.assertRaisesRegex(C1Error, ">= 4"):
            validate_gate_manifest(standard)
        wrong_policy = copy.deepcopy(low)
        wrong_policy["runtime"]["host_load_policy"] = host_load_limits(2)
        with self.assertRaisesRegex(C1Error, "host_load_policy"):
            validate_gate_manifest(wrong_policy)
        for bad in ("tiny", "", None):
            m = copy.deepcopy(low); m["evaluation_profile"] = bad
            with self.assertRaisesRegex(C1Error, "evaluation_profile"):
                validate_gate_manifest(m)
        mp = self.tmp / "manifest-low-spec.json"; write_json(mp, low)
        plan = plan_gate_capture(mp, self.tmp / "plan-low-spec")
        self.assertEqual(plan["gate_status"], GATE_LOW_SPEC_PLAN_STATUS)
        self.assertNotIn(plan["gate_status"], {"C1_GATE", "C1_GATE_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT"})
        self.assertEqual(plan["evaluation_profile"], "low-spec")
        self.assertEqual(plan["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
        self.assertIn(GATE_LOW_SPEC_PROFILE_NOTICE, plan["note"])
        t = read_json(self.tmp / "plan-low-spec/schedules/tunnel-schedule.json")
        n = read_json(self.tmp / "plan-low-spec/schedules/normal-schedule.json")
        info = _validate_schedules_against_manifest(low, t, n)
        self.assertEqual(info["counts"], {"tunnel": 720, "normal": 30000})

    def test_s2_readiness_requires_streamcore_and_t1_fallback_fail_closed(self) -> None:
        def make_rt(name: str):
            capture = self.tmp / name; capture.mkdir()
            rt = _PeerRuntime(copy.deepcopy(self.man), self.deploy, capture)
            class FakeProc:
                def __init__(self):
                    self.log_path = capture / "peer-s2-server.log"
                    self.log_path.write_text("starting server\n", encoding="utf-8")
                    self.proc = types.SimpleNamespace(pid=9001)
                def alive(self): return True
            rt._spawn = lambda *a, **kw: FakeProc()
            return rt
        rt = make_rt("s2-ready-a"); patterns = []
        def log_ok(proc, pattern, timeout_s):
            patterns.append(pattern); return True
        with mock.patch("c1.gate._wait_log_regex", side_effect=log_ok), \
             mock.patch("c1.gate._wait_peer_udp_bound", return_value=True), \
             mock.patch("c1.gate._wait_peer_tcp_bound", return_value=True) as tcp:
            rt._start_s2()
        self.assertEqual(patterns, [r"serve:\s*listening", r"profile:\s*streamCoreV1",
                                    r"streamcore:.*alpn=ts1-streamcore/1", r"tcp-fallback:\s*carrier=T1/TLS-TCP"])
        tcp.assert_called_once()
        self.assertEqual(rt.readiness["s2"]["listener_port"], 19443)
        self.assertTrue(rt.readiness["s2"]["tcp_fallback_bound"])
        rt2 = make_rt("s2-ready-b")
        with mock.patch("c1.gate._wait_log_regex", return_value=True), \
             mock.patch("c1.gate._wait_peer_udp_bound", return_value=True), \
             mock.patch("c1.gate._wait_peer_tcp_bound", return_value=False):
            with self.assertRaisesRegex(C1Error, "T1/TLS-TCP fallback port 19443 not listening"):
                rt2._start_s2()
        self.assertNotIn("s2", rt2.readiness)
        rt3 = make_rt("s2-ready-c")
        def missing_fallback(proc, pattern, timeout_s): return "tcp-fallback" not in pattern
        with mock.patch("c1.gate._wait_log_regex", side_effect=missing_fallback), \
             mock.patch("c1.gate._wait_peer_udp_bound", return_value=True), \
             mock.patch("c1.gate._wait_peer_tcp_bound", return_value=True):
            with self.assertRaisesRegex(C1Error, "T1/TLS-TCP fallback listener"):
                rt3._start_s2()
        self.assertNotIn("s2", rt3.readiness)

    def test_low_spec_smoke_status_and_free_floor_fail_closed(self) -> None:
        stack, mp, deploy, out = self._smoke_environment("low-spec", low_spec=True)
        with stack:
            res = run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertEqual(res["gate_status"], GATE_LOW_SPEC_SMOKE_STATUS)
        self.assertNotEqual(res["gate_status"], GATE_SMOKE_STATUS)
        self.assertEqual(res["evaluation_profile"], "low-spec")
        self.assertEqual(res["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
        self.assertEqual(res["recommended_manifest_fields"]["evaluation_profile"], "low-spec")
        self.assertEqual(res["recommended_manifest_fields"]["host_load_policy"], host_load_limits(4, "low-spec"))
        self.assertIn(GATE_LOW_SPEC_PROFILE_NOTICE, res["note"])
        on_disk = read_json(out / "gate-smoke-measurements.json")
        self.assertEqual(on_disk["gate_status"], GATE_LOW_SPEC_SMOKE_STATUS)
        self.assertEqual(on_disk["evaluation_profile"], "low-spec")
        stack, mp, deploy, out = self._smoke_environment("low-spec-lowdisk", low_spec=True, root_free_bytes=10 * 1024 ** 3 - 1)
        with stack:
            with self.assertRaisesRegex(C1Error, "smoke minimum"):
                run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertFalse(out.exists())

    def test_low_spec_capture_is_labeled_not_original_c1(self) -> None:
        stack, mp, ap, pdir, man = self._capture_environment("low-spec-capture", low_spec=True)
        with stack:
            res = run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertEqual(res["gate_status"], GATE_LOW_SPEC_CAPTURE_STATUS)
        self.assertNotEqual(res["gate_status"], GATE_CAPTURE_STATUS)
        self.assertEqual(res["evaluation_profile"], "low-spec")
        self.assertEqual(res["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
        cap = Path(res["capture_dir"])
        summary = read_json(cap / "capture-summary.json"); ledger = read_json(cap / "capture-ledger.json")
        self.assertEqual(summary["gate_status"], GATE_LOW_SPEC_CAPTURE_STATUS)
        self.assertEqual(summary["evaluation_profile"], "low-spec")
        self.assertEqual(summary["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
        self.assertIn(GATE_LOW_SPEC_PROFILE_NOTICE, summary["note"])
        self.assertEqual(ledger["gate_status"], GATE_LOW_SPEC_CAPTURE_STATUS)
        self.assertEqual(ledger["evaluation_profile"], "low-spec")
        self.assertEqual(ledger["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
        self.assertTrue(all(s["evaluation_profile"] == "low-spec" for s in ledger["sessions"]))

    def test_run_gate_capture_rejects_plan_profile_mismatch_before_peer_start(self) -> None:
        mp, ap, pdir, man = self._write_capture_inputs("profile-mismatch", low_spec=True)
        plan_path = pdir / "GATE-PLAN.json"; plan = read_json(plan_path)
        plan["evaluation_profile"] = "standard"; write_json(plan_path, plan)
        out_root = Path(man["runtime"]["output_root"])
        with mock.patch("c1.gate.validate_gate_manifest", side_effect=lambda m: copy.deepcopy(m)), \
             mock.patch("c1.gate.preflight_gate", return_value={"ok": True}), \
             mock.patch.object(_PeerRuntime, "start", side_effect=AssertionError("peer must not start for a mismatched plan profile")):
            with self.assertRaisesRegex(C1Error, "plan evaluation_profile differs"):
                run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertFalse(out_root.exists())

    def test_low_spec_capture_validation_and_package_are_labeled(self) -> None:
        cap, ap, t, n = self._make_capture_fixture(low_spec=True)
        mp = self.tmp / "fixture-manifest-low.json"
        man = validate_gate_manifest(read_json(mp)); man.pop("_validated_projection", None)
        fake = {"ok": True, "corpus_tier": "test-small", "target_failures": [],
                "counts": {"tunnel": len(t["sessions"]), "normal": len(n["sessions"])}}
        with mock.patch("c1.package._validate_schedules_against_manifest", return_value=fake):
            val = validate_gate_capture(man, mp, ap, cap, CODE_ROOT, deploy_root=self.deploy)
            self.assertTrue(val["ok"]); self.assertEqual(val["evaluation_profile"], "low-spec")
            self.assertEqual(val["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
            out = self.tmp / "gate-package-low"; key = "33" * 32
            with mock.patch.dict(sys.modules, self._fake_crypto()):
                rel = build_gate_packages(mp, ap, cap, out, CODE_ROOT, key, deploy_root=self.deploy)
                self.assertEqual(rel["gate_status"], GATE_PACKAGE_STATUS)
                self.assertEqual(rel["evaluation_profile"], "low-spec")
                self.assertEqual(rel["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)
                ver = verify_gate_package(out, mp, ap, CODE_ROOT, deploy_root=self.deploy, capture_dir=cap, custodian_key_hex=key)
                self.assertTrue(ver["ok"]); self.assertTrue(ver["capture_reverified"])
                self.assertEqual(ver["evaluation_profile"], "low-spec")
                self.assertEqual(ver["profile_notice"], GATE_LOW_SPEC_PROFILE_NOTICE)

    def test_ci_small_manifest_plan_projection_and_negative_guards(self) -> None:
        ci = copy.deepcopy(self.man)
        ci["evaluation_profile"] = "ci-small"
        ci["normal"]["total"] = 3000
        ci["tunnel"]["per_cell_per_round"] = 2
        ci["runtime"]["host_load_policy"] = host_load_limits(4, "ci-small")
        validated = validate_gate_manifest(ci)
        proj = validated.pop("_validated_projection")
        self.assertEqual(proj["evaluation_profile"], "ci-small")
        self.assertEqual(proj["alpha_grid"], [0.05, 0.10])
        self.assertEqual(proj["normal_training_corpus_sessions"], 3000)
        self.assertEqual(proj["tunnel_sessions"], 360)
        self.assertEqual(proj["minimum_normal_sessions"], 3000)
        self.assertEqual(proj["minimum_tunnel_sessions"], 360)
        self.assertEqual(proj["projection_target"], proj["projection_minimum"])
        self.assertAlmostEqual(proj["estimated_normal_wall_hours"], 6.25)
        self.assertAlmostEqual(proj["estimated_tunnel_wall_hours"], 7.0)
        self.assertAlmostEqual(proj["estimated_total_pure_capture_hours"], 13.25)
        ci8 = copy.deepcopy(ci)
        ci8["normal"]["slots"] = 8
        ci8["platform"]["ipv4_pool"] = [f"10.20.0.{i}" for i in range(11, 19)]
        v8 = validate_gate_manifest(ci8); p8 = v8.pop("_validated_projection")
        self.assertAlmostEqual(p8["estimated_normal_wall_hours"], 3.125)
        self.assertAlmostEqual(p8["estimated_tunnel_wall_hours"], 7.0)
        self.assertAlmostEqual(p8["estimated_total_pure_capture_hours"], 10.125)
        self.assertEqual(validate_gate_smoke_manifest(ci)["evaluation_profile"], "ci-small")
        mp = self.tmp / "manifest-ci-small.json"; write_json(mp, ci)
        plan = plan_gate_capture(mp, self.tmp / "plan-ci-small")
        self.assertEqual(plan["gate_status"], GATE_CI_SMALL_PLAN_STATUS)
        self.assertNotEqual(plan["gate_status"], GATE_LOW_SPEC_PLAN_STATUS)
        self.assertNotEqual(plan["gate_status"], "C1_GATE_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT")
        self.assertEqual(plan["evaluation_profile"], "ci-small")
        self.assertEqual(plan["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
        self.assertIn(GATE_CI_SMALL_PROFILE_NOTICE, plan["note"])
        t = read_json(self.tmp / "plan-ci-small/schedules/tunnel-schedule.json")
        n = read_json(self.tmp / "plan-ci-small/schedules/normal-schedule.json")
        info = _validate_schedules_against_manifest(ci, t, n)
        self.assertEqual(info["counts"], {"tunnel": 360, "normal": 3000})
        self.assertEqual(info["corpus_tier"], "target")
        self.assertEqual(info["target_failures"], [])
        for value in (30000, 3001, 2999):
            bad = copy.deepcopy(ci); bad["normal"]["total"] = value
            with self.assertRaisesRegex(C1Error, r"normal\.total must be 3000"):
                validate_gate_manifest(bad)
        for per in (4, 8, 1):
            bad = copy.deepcopy(ci); bad["tunnel"]["per_cell_per_round"] = per
            with self.assertRaisesRegex(C1Error, r"per_cell_per_round must be 2"):
                validate_gate_manifest(bad)
        bad = copy.deepcopy(ci); bad["platform"]["cpu_count"] = 1
        bad["runtime"]["host_load_policy"] = host_load_limits(1, "ci-small")
        with self.assertRaisesRegex(C1Error, r">= 2"):
            validate_gate_manifest(bad)
        bad = copy.deepcopy(ci); bad["runtime"]["host_load_policy"] = host_load_limits(4, "standard")
        with self.assertRaisesRegex(C1Error, "host_load_policy"):
            validate_gate_manifest(bad)
        bad = copy.deepcopy(ci); bad["evaluation_profile"] = "ci-large"
        with self.assertRaisesRegex(C1Error, "evaluation_profile"):
            validate_gate_manifest(bad)

    def test_ci_small_smoke_status_free_floor_and_recommended_fields(self) -> None:
        stack, mp, deploy, out = self._smoke_environment("ci-small", ci_small=True)
        with stack:
            res = run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertEqual(res["gate_status"], GATE_CI_SMALL_SMOKE_STATUS)
        self.assertNotEqual(res["gate_status"], GATE_SMOKE_STATUS)
        self.assertNotEqual(res["gate_status"], GATE_LOW_SPEC_SMOKE_STATUS)
        self.assertEqual(res["evaluation_profile"], "ci-small")
        self.assertEqual(res["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
        rec = res["recommended_manifest_fields"]
        self.assertEqual(rec["evaluation_profile"], "ci-small")
        self.assertEqual(rec["host_load_policy"], host_load_limits(4, "ci-small"))
        self.assertEqual(rec["normal_total"], 3000)
        self.assertEqual(rec["normal_rounds"], 15)
        self.assertEqual(rec["tunnel_rounds"], 15)
        self.assertEqual(rec["per_cell_per_round"], 2)
        self.assertIn("CI-small", res["note"])
        self.assertIn(GATE_CI_SMALL_PROFILE_NOTICE, res["note"])
        on_disk = read_json(out / "gate-smoke-measurements.json")
        self.assertEqual(on_disk["gate_status"], GATE_CI_SMALL_SMOKE_STATUS)
        self.assertEqual(on_disk["evaluation_profile"], "ci-small")
        self.assertEqual(on_disk["recommended_manifest_fields"], rec)
        stack, mp, deploy, out = self._smoke_environment("ci-small-lowdisk", ci_small=True, root_free_bytes=10 * 1024 ** 3 - 1)
        with stack:
            with self.assertRaisesRegex(C1Error, "smoke minimum"):
                run_gate_smoke(mp, deploy, out, CODE_ROOT, sessions_per_profile=3)
        self.assertFalse(out.exists())

    def test_ci_small_capture_run_labels_and_profile_mismatch_guard(self) -> None:
        stack, mp, ap, pdir, man = self._capture_environment("ci-small-capture", ci_small=True)
        with stack:
            res = run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertEqual(res["gate_status"], GATE_CI_SMALL_CAPTURE_STATUS)
        self.assertNotEqual(res["gate_status"], GATE_CAPTURE_STATUS)
        self.assertNotEqual(res["gate_status"], GATE_LOW_SPEC_CAPTURE_STATUS)
        self.assertEqual(res["evaluation_profile"], "ci-small")
        self.assertEqual(res["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
        cap = Path(res["capture_dir"])
        summary = read_json(cap / "capture-summary.json"); ledger = read_json(cap / "capture-ledger.json")
        self.assertEqual(summary["gate_status"], GATE_CI_SMALL_CAPTURE_STATUS)
        self.assertEqual(summary["evaluation_profile"], "ci-small")
        self.assertEqual(summary["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
        self.assertIn(GATE_CI_SMALL_PROFILE_NOTICE, summary["note"])
        self.assertEqual(ledger["gate_status"], GATE_CI_SMALL_CAPTURE_STATUS)
        self.assertEqual(ledger["evaluation_profile"], "ci-small")
        self.assertEqual(ledger["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
        self.assertTrue(all(s["evaluation_profile"] == "ci-small" for s in ledger["sessions"]))
        mp, ap, pdir, man = self._write_capture_inputs("ci-small-mismatch", ci_small=True)
        plan_path = pdir / "GATE-PLAN.json"; plan = read_json(plan_path)
        plan["evaluation_profile"] = "low-spec"; write_json(plan_path, plan)
        out_root = Path(man["runtime"]["output_root"])
        with mock.patch("c1.gate.validate_gate_manifest", side_effect=lambda m: copy.deepcopy(m)), \
             mock.patch("c1.gate.preflight_gate", return_value={"ok": True}), \
             mock.patch.object(_PeerRuntime, "start", side_effect=AssertionError("peer must not start for a mismatched ci-small plan")):
            with self.assertRaisesRegex(C1Error, "plan evaluation_profile differs"):
                run_gate_capture(mp, ap, pdir, CODE_ROOT, self.deploy, now=_dt.datetime.now(_dt.timezone.utc))
        self.assertFalse(out_root.exists())

    def test_ci_small_capture_validation_package_and_handoff_labels(self) -> None:
        cap, ap, t, n = self._make_capture_fixture(ci_small=True)
        mp = self.tmp / "fixture-manifest-ci-small.json"
        man = validate_gate_manifest(read_json(mp)); man.pop("_validated_projection", None)
        fake = {"ok": True, "corpus_tier": "test-small", "target_failures": [],
                "counts": {"tunnel": len(t["sessions"]), "normal": len(n["sessions"])}}
        with mock.patch("c1.package._validate_schedules_against_manifest", return_value=fake):
            val = validate_gate_capture(man, mp, ap, cap, CODE_ROOT, deploy_root=self.deploy)
            self.assertTrue(val["ok"]); self.assertEqual(val["evaluation_profile"], "ci-small")
            self.assertEqual(val["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
            out = self.tmp / "gate-package-ci-small"; key = "44" * 32
            with mock.patch.dict(sys.modules, self._fake_crypto()):
                rel = build_gate_packages(mp, ap, cap, out, CODE_ROOT, key, deploy_root=self.deploy)
                self.assertEqual(rel["gate_status"], GATE_CI_SMALL_PACKAGE_STATUS)
                self.assertNotEqual(rel["gate_status"], GATE_PACKAGE_STATUS)
                self.assertEqual(rel["evaluation_profile"], "ci-small")
                self.assertEqual(rel["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
                att = read_json(out / "GATE-PACKAGE-ATTESTATION.json")
                self.assertEqual(att["gate_status"], GATE_CI_SMALL_PACKAGE_STATUS)
                req = att["release_requirements"]
                self.assertEqual(req["min_normal_total"], 3000)
                self.assertEqual(req["min_normal_holdout"], 600)
                self.assertEqual(req["min_normal_calibration"], 600)
                self.assertEqual(req["min_tunnel_holdout_per_cell"], 15)
                self.assertEqual(req["min_tunnel_train_per_cell"], 15)
                self.assertEqual(req["calibration_alpha_grid"], [0.05, 0.10])
                self.assertEqual(req["bootstrap_replicates_min"], 10000)
                ver = verify_gate_package(out, mp, ap, CODE_ROOT, deploy_root=self.deploy, capture_dir=cap, custodian_key_hex=key)
                self.assertTrue(ver["ok"]); self.assertTrue(ver["capture_reverified"])
                self.assertEqual(ver["gate_status"], GATE_CI_SMALL_PACKAGE_STATUS)
                self.assertEqual(ver["evaluation_profile"], "ci-small")
                self.assertEqual(ver["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
                hd = prepare_redteam_handoff(out, self.tmp / "handoff-ci-small")
                self.assertEqual(hd["gate_status"], GATE_CI_SMALL_PACKAGE_STATUS)
                self.assertEqual(hd["evaluation_profile"], "ci-small")
                self.assertEqual(hd["profile_notice"], GATE_CI_SMALL_PROFILE_NOTICE)
                self.assertFalse(any("custodian" in k for k in hd["files"]))

if __name__ == "__main__":
    unittest.main(verbosity=2)
