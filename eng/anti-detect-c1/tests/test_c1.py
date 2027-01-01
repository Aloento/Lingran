import base64
import json
import os
import random
import socket
import struct
import sys
import tempfile
import types
import unittest
from collections import defaultdict
from pathlib import Path
from unittest import mock

from c1.common import (
    C1Error, CANDIDATES_PRIMARY, DEFAULT_BOOTSTRAP_REPLICATES, EVALUATION_PROFILE_CI_SMALL, GATE_STATUS_NONGATE, JsonlStreamWriter, NORMAL_PROFILES,
    RAW_SHAPE_KEYS, WORKLOADS, canonical_json, profile_alpha_grid, profile_minima, read_json, read_jsonl, sha256_text,
    feature_window_us_for_workload, write_json, write_jsonl,
)
from c1.features import (
    FEATURE_NAMES, FEATURE_NAMES_SHA256, FEATURE_VERSION, extract_feature_dict,
    extract_raw_file, feature_vector, forbidden_feature_names, validate_feature_row,
)
from c1.capture import shape_records_from_pcap_bytes
from c1.custody import build_packages, blind_check, decrypt_custodian_bundle
from c1.model import (
    _primary_model_check, adjudicate_redteam, alpha_key, alpha_keys_for_profile, average_precision_binary,
    calibrate_threshold, clopper_pearson, evaluate_model, gate_eligibility_failures, gate_minima_failures,
    grouped_folds, primary_gate_status, roc_auc_binary, search_candidates, train_primary,
)
from c1.schedule import make_tunnel_schedule, make_normal_schedule, opaque_session_id, schedule_minima_failures
from c1 import __version__


def _row(sid, t, d, w, udp=False):
    return {"session_id": sid, "direction": d, "relative_time_us": t, "packet_wire_length": w, "ip_payload_length": max(0, w - 40), "udp_datagram_boundary": udp}


def _feature_row(sid, wire=100):
    d = extract_feature_dict([_row(sid, 0, "c2s", wire), _row(sid, 1000, "s2c", 500)])
    return {"session_id": sid, "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": [d[n] for n in FEATURE_NAMES]}


def _make_small_schedule(run_id="unit-test"):
    ts = make_tunnel_schedule(run_id + "-t", rounds=2, per_cell_per_round=2, seed=7)
    ns = make_normal_schedule(run_id + "-n", total=50, rounds=5, seed=7)
    features = {}
    for row in ts["sessions"] + ns["sessions"]:
        sid = row["session_id"]
        d = extract_feature_dict([_row(sid, 0, "c2s", 100 + (sum(ord(c) for c in sid) % 50)), _row(sid, 1000, "s2c", 500)])
        features[sid] = {"session_id": sid, "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": [d[n] for n in FEATURE_NAMES]}
    return ts, ns, features


class FeatureTests(unittest.TestCase):
    def test_feature_schema_fixed(self):
        self.assertEqual(len(FEATURE_NAMES), 281)
        self.assertEqual(len(set(FEATURE_NAMES)), len(FEATURE_NAMES))
        self.assertEqual(FEATURE_NAMES_SHA256, sha256_text("\n".join(FEATURE_NAMES)))
        self.assertEqual(forbidden_feature_names(), [])

    def test_extract_deterministic_and_window(self):
        rows = [_row("s", 0, "c2s", 1250), _row("s", 1000, "s2c", 1250), _row("s", 2_000_000, "c2s", 100, True), _row("s", 31_000_000, "s2c", 999)]
        a = extract_feature_dict(rows)
        b = extract_feature_dict(list(reversed(rows)))
        self.assertEqual(a, b)
        self.assertEqual(a["c2s_packets_total"], 2.0)
        self.assertEqual(a["s2c_packets_total"], 1.0)
        self.assertEqual(a["total_packets"], 3.0)
        self.assertEqual(a["global_udp_datagram_count"], 1.0)
        self.assertEqual(list(a.keys()), FEATURE_NAMES)
        self.assertEqual(a["first_00_wire_len"], 1250.0)
        self.assertEqual(a["first_02_dir_bit"], 1.0)
        self.assertEqual(a["first_03_dir_bit"], -1.0)

    def test_declared_observation_windows_from_workload_table(self):
        # Lead interpretation frozen 2026-12-30: use each workload's declared full
        # observation duration, not a blanket 30 s (W6 includes idle + resume).
        self.assertEqual(
            [feature_window_us_for_workload(w) for w in ("W1", "W2", "W3", "W4", "W5", "W6")],
            [30_000_000, 120_000_000, 90_000_000, 30_000_000, 60_000_000, 90_000_000],
        )
        rows = [_row("s", 0, "c2s", 100), _row("s", 45_000_000, "c2s", 200), _row("s", 85_000_000, "s2c", 300), _row("s", 91_000_000, "s2c", 400)]
        self.assertEqual(extract_feature_dict(rows, window_us=feature_window_us_for_workload("W1"))["total_packets"], 1.0)
        self.assertEqual(extract_feature_dict(rows, window_us=feature_window_us_for_workload("W2"))["total_packets"], 4.0)
        self.assertEqual(extract_feature_dict(rows, window_us=feature_window_us_for_workload("W3"))["total_packets"], 3.0)
        self.assertEqual(extract_feature_dict(rows, window_us=feature_window_us_for_workload("W4"))["total_packets"], 1.0)
        self.assertEqual(extract_feature_dict(rows, window_us=feature_window_us_for_workload("W5"))["total_packets"], 2.0)
        self.assertEqual(extract_feature_dict(rows, window_us=feature_window_us_for_workload("W6"))["total_packets"], 3.0)

    def test_raw_keys_and_feature_row_strict(self):
        with self.assertRaises(Exception):
            extract_feature_dict([{"session_id": "s", "direction": "c2s", "relative_time_us": 0, "packet_wire_length": 1, "ip_payload_length": 1, "udp_datagram_boundary": False, "payload": "x"}])
        v = feature_vector([_row("s", 0, "c2s", 100)])
        row = {"session_id": "s", "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": v}
        validate_feature_row(row)
        with self.assertRaises(Exception):
            validate_feature_row({**row, "label": "tunnel"})


class PcapTests(unittest.TestCase):
    @staticmethod
    def _frame(src, dst, sport, dport, proto, payload_len, tag):
        ip_total = 20 + 8 + payload_len
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
        udp = struct.pack("!HHHH", sport, dport, 8 + payload_len, 0)
        payload = bytes([tag]) * payload_len
        eth = b"\x00" * 12 + b"\x08\x00"
        return eth + ip + udp + payload

    def test_pcap_shape_extraction_and_snaplen(self):
        c2s = self._frame("10.0.0.2", "10.0.0.1", 44444, 443, 17, 1200, 1)
        s2c = self._frame("10.0.0.1", "10.0.0.2", 443, 44444, 17, 600, 2)
        other = self._frame("10.0.0.3", "10.0.0.1", 1111, 443, 6, 100, 3)
        pcap = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 96, 1)
        for i, pkt in enumerate((c2s, s2c, other)):
            ts_us = [0, 250000, 500000][i]
            incl = pkt[:96]
            pcap += struct.pack("<IIII", 1700000000, ts_us, len(incl), len(pkt)) + incl
        shp = shape_records_from_pcap_bytes(pcap, "sess-1", "10.0.0.2", "10.0.0.1", client_port=44444, server_port=443)
        self.assertEqual(shp["stats"]["packets_total"], 3)
        self.assertEqual(len(shp["records"]), 2)
        self.assertEqual(shp["stats"]["packets_skipped"], 1)
        r0, r1 = shp["records"]
        self.assertEqual(set(r0.keys()), set(RAW_SHAPE_KEYS))
        self.assertEqual(r0["direction"], "c2s")
        self.assertEqual(r1["direction"], "s2c")
        self.assertEqual(r0["packet_wire_length"], len(c2s))
        self.assertEqual(r1["relative_time_us"], 250000)
        self.assertEqual(r0["ip_payload_length"], 1208)
        self.assertTrue(r0["udp_datagram_boundary"])
        text = json.dumps(shp["records"])
        self.assertNotIn("10.0.0", text)


class ScheduleCustodyTests(unittest.TestCase):
    def test_opaque_ids_and_split_balance(self):
        ts, ns, _ = _make_small_schedule()
        self.assertEqual(len(ts["sessions"]), 2 * 6 * 2 * 2)
        for row in ts["sessions"]:
            self.assertTrue(row["session_id"].startswith("sid-"))
            self.assertNotIn(row["candidate"], row["session_id"])
            self.assertNotIn(row["workload"], row["session_id"])
        keyed = {}
        for r in ts["sessions"]:
            key = (r["candidate"], r["workload"], r["split"])
            keyed[key] = keyed.get(key, 0) + 1
        self.assertEqual(set(keyed.values()), {2})
        self.assertEqual(len(ns["sessions"]), 50)
        self.assertTrue(set(r["split"] for r in ns["sessions"]) == {"train", "calibration", "holdout"})
        for p in NORMAL_PROFILES:
            self.assertEqual(ns["counts"][p], {"train": 6, "calibration": 2, "holdout": 2})
        self.assertTrue(schedule_minima_failures(ts["sessions"], ns["sessions"], target=True))

    def test_custody_label_strip(self):
        ts, ns, features = _make_small_schedule("unit-custody")
        with tempfile.TemporaryDirectory() as td:
            man = build_packages(Path(td) / "pkg", ts, ns, features, gate_status="NOT_A_GATE")
            self.assertTrue(man["label_strip_check"]["ok"])
            self.assertFalse(man["custodian_bundle_encrypted"])
            blind = read_jsonl(Path(td) / "pkg/blind-B/features.jsonl")
            self.assertTrue(all(set(r.keys()) == {"session_id", "extractor_version", "feature_names_sha256", "features"} for r in blind))
            dev = read_jsonl(Path(td) / "pkg/development-D/features.jsonl")
            self.assertTrue(all("candidate" not in r and "workload" not in r for r in dev))
            self.assertTrue(blind_check(blind)["ok"])
            with self.assertRaises(Exception):
                build_packages(Path(td) / "pkg", ts, ns, features, gate_status="C1_GATE_CANDIDATE")

    def test_custodian_train_group_map_per_cell_and_hidden_from_dev(self):
        ts, ns, features = _make_small_schedule("unit-custody-map")
        with tempfile.TemporaryDirectory() as td:
            man = build_packages(Path(td) / "pkg", ts, ns, features, gate_status="NOT_A_GATE")
            self.assertEqual(man["train_group_map_groups"], 12)
            sealed = read_json(Path(td) / "pkg/custodian-only/holdout-labels.sealed.json")
            payload = json.loads(sealed["data"])
            gmap = payload["train_group_map"]
            self.assertEqual(len(gmap), 12)
            self.assertEqual(set((v["candidate"], v["workload"]) for v in gmap.values()), {(c, w) for c in ("S2", "U2") for w in WORKLOADS})
            self.assertEqual(len(set(gmap)), 12)
            dev = read_jsonl(Path(td) / "pkg/development-D/features.jsonl")
            train_gids = {str(r["group_id"]) for r in dev if r["label"] == "tunnel" and r["split"] == "train"}
            self.assertEqual(train_gids, set(gmap))
            self.assertTrue(all("candidate" not in r and "workload" not in r and "train_group_map" not in r for r in dev))


class ScheduleReviewRegressionTests(unittest.TestCase):
    def test_tunnel_split_randomized_equal_per_block(self):
        ts = make_tunnel_schedule("unit-split", rounds=15, per_cell_per_round=8, seed=1)
        blocks = defaultdict(list)
        for row in ts["sessions"]:
            blocks[(row["candidate"], row["workload"], row["round"])].append(row)
        self.assertEqual(len(blocks), 2 * 6 * 15)
        canonical = tuple(["train"] * 4 + ["holdout"] * 4)
        fixed_order = 0
        sequences = set()
        for key, rows in blocks.items():
            self.assertEqual(len(rows), 8)
            ordered = sorted(rows, key=lambda r: r["order_in_block"])
            seq = tuple(r["split"] for r in ordered)
            self.assertEqual(seq.count("train"), 4)
            self.assertEqual(seq.count("holdout"), 4)
            sequences.add(seq)
            if seq == canonical:
                fixed_order += 1
        # Not every block may be TTTTHHHH; over 180 randomized blocks the chance
        # that >=20 match the old fixed sequence is astronomically small.
        self.assertLess(fixed_order, 20)
        self.assertGreater(len(sequences), 20)

    def test_normal_splits_whole_round_clusters_no_leak(self):
        ns = make_normal_schedule("unit-normal", total=50000, rounds=15, seed=1)
        self.assertEqual(len(ns["sessions"]), 50000)
        self.assertEqual(ns["round_counts"], {"train": 9, "calibration": 3, "holdout": 3})
        round_splits = defaultdict(set)
        profile_round_splits = defaultdict(set)
        per_profile = defaultdict(lambda: {"train": 0, "calibration": 0, "holdout": 0})
        seen_sids = set()
        for row in ns["sessions"]:
            round_splits[row["round"]].add(row["split"])
            profile_round_splits[(row["profile"], row["round"])].add(row["split"])
            per_profile[row["profile"]][row["split"]] += 1
            seen_sids.add(row["session_id"])
        self.assertEqual(len(seen_sids), 50000)
        self.assertTrue(all(len(v) == 1 for v in round_splits.values()))
        self.assertTrue(all(len(v) == 1 for v in profile_round_splits.values()))
        split_sets = {k: set(v) for k, v in ns["split_rounds"].items()}
        self.assertEqual(split_sets["train"] & split_sets["calibration"], set())
        self.assertEqual(split_sets["train"] & split_sets["holdout"], set())
        self.assertEqual(split_sets["calibration"] & split_sets["holdout"], set())
        self.assertEqual(split_sets["train"] | split_sets["calibration"] | split_sets["holdout"], set(range(15)))
        for p in NORMAL_PROFILES:
            self.assertEqual(per_profile[p], {"train": 6000, "calibration": 2000, "holdout": 2000})

    def test_normal_execution_order_rounds_contiguous_two_split_transitions(self):
        ns = make_normal_schedule("unit-normal-order", total=50000, rounds=15, seed=1)
        rows = ns["sessions"]
        self.assertEqual([int(r["order_in_block"]) for r in rows], list(range(len(rows))))
        seen_rounds: list[int] = []
        round_intervals: dict[int, list[int]] = {}
        for i, row in enumerate(rows):
            r = int(row["round"])
            if not seen_rounds or seen_rounds[-1] != r:
                seen_rounds.append(r)
                round_intervals[r] = [i, i]
            round_intervals[r][1] = i
        self.assertEqual(seen_rounds, list(range(15)))
        for a, b in zip(seen_rounds, seen_rounds[1:]):
            self.assertEqual(round_intervals[a][1] + 1, round_intervals[b][0])
        transitions = [i for i in range(1, len(rows)) if rows[i]["split"] != rows[i - 1]["split"]]
        self.assertEqual(len(transitions), 2)
        split_seq = []
        for row in rows:
            if not split_seq or split_seq[-1] != row["split"]:
                split_seq.append(row["split"])
        self.assertEqual(split_seq, ["train", "calibration", "holdout"])
        self.assertEqual(set(r["split"] for r in rows[:round_intervals[8][1] + 1]), {"train"})
        self.assertEqual(set(r["split"] for r in rows[round_intervals[9][0]:round_intervals[11][1] + 1]), {"calibration"})
        self.assertEqual(set(r["split"] for r in rows[round_intervals[12][0]:]), {"holdout"})
        # Both campaign runners preserve this order: tunnel sorts by (round, order_in_block),
        # normal iterates the schedule list directly; the schedule list is already round-contiguous.
        self.assertEqual([(r["round"], r["order_in_block"]) for r in rows], sorted((r["round"], r["order_in_block"]) for r in rows))

    def test_session_ids_are_csprng_not_derived_from_run_id(self):
        a = opaque_session_id("run", "tunnel", "S2", "W1", 0, 0)
        b = opaque_session_id("run", "tunnel", "S2", "W1", 0, 0)
        self.assertNotEqual(a, b)
        old_style = "sid-" + sha256_text("known-run|tunnel|S2|W1|0|0")[:20]
        self.assertNotEqual(a, old_style)
        ts = make_tunnel_schedule("known-run", rounds=2, per_cell_per_round=2, seed=5)
        ids = {r["session_id"] for r in ts["sessions"]}
        self.assertEqual(len(ids), len(ts["sessions"]))
        for cand in ("S2", "U2"):
            for w in WORKLOADS:
                for r in range(2):
                    for slot in range(2):
                        for pos in range(2):
                            old = "sid-" + sha256_text(f"known-run|tunnel|{cand}|{w}|{r}|{slot * 10 + pos}")[:20]
                            self.assertNotIn(old, ids)
        old_group = "TG-" + sha256_text("known-run|W1")[:8]
        self.assertTrue(all(r["dev_group"] != old_group for r in ts["sessions"] if r["workload"] == "W1"))


class CampaignAndWriterTests(unittest.TestCase):
    def test_gate_like_capture_manifests_fail_closed(self):
        from c1.campaign import _require_nongate_capture
        self.assertEqual(_require_nongate_capture({"mode": "non_gate", "gate_status": "NOT_A_GATE", "capture": {"isolation": None}}), GATE_STATUS_NONGATE)
        bad = [
            {"mode": "gate_candidate", "gate_status": "C1_GATE_CANDIDATE", "capture": {}},
            {"mode": "non_gate", "gate_status": "C1_GATE_CANDIDATE", "capture": {}},
            {"mode": "gate_candidate", "gate_status": "NOT_A_GATE", "capture": {}},
            {"mode": "non_gate", "gate_status": "NOT_A_GATE", "capture": {"isolation": "per_session_netns"}},
        ]
        for man in bad:
            with self.assertRaises(C1Error):
                _require_nongate_capture(man)

    def test_run_normal_campaign_refuses_gate_manifest_before_output(self):
        from c1 import campaign
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            man = {"run_id": "unit-gate-refuse", "mode": "gate_candidate", "gate_status": "C1_GATE_CANDIDATE", "capture": {"isolation": "per_session_netns", "bpf_filter": "host 127.0.0.1"}, "target": {"host": "127.0.0.1", "port": 1}}
            mp = tdp / "manifest.json"
            write_json(mp, man)
            out = tdp / "out"
            with self.assertRaises(C1Error):
                campaign.run_normal_campaign(mp, out)
            self.assertFalse(out.exists())
            with self.assertRaises(C1Error):
                campaign.run_tunnel_campaign(mp, out)
            self.assertFalse(out.exists())

    def test_streaming_writer_is_linear_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "features.jsonl"
            rows = [{"session_id": f"sid-{i}", "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": [float(i % 7), 1.0]} for i in range(400)]
            with JsonlStreamWriter(p, flush_every=17) as w:
                for row in rows:
                    w.write(row)
                self.assertEqual(w.rows, 400)
                expected_total = sum(len((canonical_json(r) + "\n").encode("utf-8")) for r in rows)
                self.assertEqual(w.bytes_written, expected_total)
            self.assertEqual(p.stat().st_size, expected_total)
            row_bytes = expected_total / len(rows)
            naive_cumulative = row_bytes * len(rows) * (len(rows) + 1) / 2
            self.assertGreater(naive_cumulative, expected_total * 100)
            with self.assertRaises(C1Error):
                with JsonlStreamWriter(p) as w2:
                    w2.write(rows[0])

    def test_execution_order_helper_used_by_both_runners_restores_round_blocks(self):
        from c1.campaign import execution_order
        ns = make_normal_schedule("unit-exec-order", total=600, rounds=5, seed=11)
        shuffled = list(ns["sessions"])
        random.Random(7).shuffle(shuffled)
        got = execution_order(shuffled)
        self.assertEqual([r["session_id"] for r in got], [r["session_id"] for r in ns["sessions"]])
        rounds_seen = []
        for row in got:
            if not rounds_seen or rounds_seen[-1] != row["round"]:
                rounds_seen.append(row["round"])
        self.assertEqual(rounds_seen, list(range(5)))
        transitions = sum(1 for a, b in zip(got, got[1:]) if a["split"] != b["split"])
        self.assertEqual(transitions, 2)


class StatsTests(unittest.TestCase):
    def test_threshold_and_intervals(self):
        negs = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
        self.assertEqual(calibrate_threshold(negs, 0.2), 1.0)
        self.assertGreater(calibrate_threshold(negs, 0.001), 1.0)
        self.assertEqual(alpha_key(0.001), "0.001")
        self.assertEqual(alpha_key(0.01), "0.010")
        lo, hi = clopper_pearson(0, 100)
        self.assertEqual(lo, 0.0)
        self.assertLess(hi, 0.05)
        self.assertAlmostEqual(roc_auc_binary([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8]), 0.75)
        self.assertAlmostEqual(average_precision_binary([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8]), 5.0 / 6.0)

    def test_search_and_folds_deterministic(self):
        a = search_candidates(5, 42)
        b = search_candidates(5, 42)
        self.assertEqual(a, b)
        folds = grouped_folds([0, 0, 1, 1, 2, 2, 3, 3], 2)
        self.assertEqual(sum(len(f) for f in folds), 8)
        with self.assertRaises(Exception):
            grouped_folds([0, 0], 2)

    def test_gate_eligibility_requires_frozen_folds(self):
        self.assertEqual(gate_eligibility_failures("lightgbm", 24, 5, 5), [])
        self.assertTrue(gate_eligibility_failures("lightgbm", 24, 2, 2))
        self.assertTrue(gate_eligibility_failures("lightgbm", 24, 7, 7))
        self.assertTrue(gate_eligibility_failures("lightgbm", 24, 5, 4))
        self.assertTrue(gate_eligibility_failures("lightgbm", 8, 5, 5))
        self.assertTrue(gate_eligibility_failures("sklearn_hist_gbdt_nongate_fallback", 24, 5, 5))

    def test_primary_gate_status_fails_closed_on_criterion(self):
        self.assertEqual(primary_gate_status(False, False, False), "NOT_A_GATE")
        self.assertEqual(primary_gate_status(True, True, False), "C1_NOT_PROVEN_PRIMARY_CRITERION_NOT_MET")
        self.assertNotIn("AWAIT", primary_gate_status(True, True, False))
        self.assertEqual(primary_gate_status(True, True, True), "C1_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2")

    def test_ci_small_profile_constants_and_status_labels(self):
        self.assertEqual(profile_alpha_grid("standard"), (0.001, 0.01))
        self.assertEqual(profile_alpha_grid("low-spec"), (0.001, 0.01))
        self.assertEqual(profile_alpha_grid("ci-small"), (0.05, 0.10))
        self.assertEqual(alpha_keys_for_profile("ci-small"), ("0.050", "0.100"))
        self.assertEqual(alpha_key(0.05), "0.050")
        self.assertEqual(alpha_key(0.10), "0.100")
        self.assertEqual(profile_minima("ci-small"), {"evaluation_profile": "ci-small", "tier": "ci-small-only",
                                                    "normal_total": 3000, "normal_calibration": 600,
                                                    "normal_holdout": 600, "tunnel_per_cell": 15})
        standard = profile_minima("standard")
        self.assertEqual((standard["normal_total"], standard["normal_calibration"], standard["normal_holdout"], standard["tunnel_per_cell"]),
                         (30000, 6000, 6000, 30))
        self.assertEqual(profile_minima("low-spec"), {**standard, "evaluation_profile": "low-spec"})
        target = profile_minima("standard", target=True)
        self.assertEqual((target["normal_total"], target["normal_calibration"], target["normal_holdout"], target["tunnel_per_cell"]),
                         (50000, 10000, 10000, 60))
        self.assertEqual(primary_gate_status(False, False, False, EVALUATION_PROFILE_CI_SMALL), "C1_CI_SMALL_NOT_A_GATE")
        self.assertEqual(primary_gate_status(True, False, True, "ci-small"), "C1_CI_SMALL_NOT_PROVEN_BLOCKED")
        self.assertEqual(primary_gate_status(True, True, False, "ci-small"), "C1_CI_SMALL_NOT_PROVEN_PRIMARY_CRITERION_NOT_MET")
        self.assertEqual(primary_gate_status(True, True, True, "ci-small"), "C1_CI_SMALL_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2")
        self.assertEqual(primary_gate_status(True, True, True), "C1_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2")
        with self.assertRaises(C1Error):
            profile_alpha_grid("tiny")

    def test_ci_small_minima_exact_corpus_and_fail_closed(self):
        ts = make_tunnel_schedule("ci-small-t", rounds=15, per_cell_per_round=2, seed=3)
        ns = make_normal_schedule("ci-small-n", total=3000, rounds=15, seed=3)
        self.assertEqual(len(ts["sessions"]), 360)
        self.assertEqual(len(ns["sessions"]), 3000)
        self.assertEqual(schedule_minima_failures(ts["sessions"], ns["sessions"], profile="ci-small"), [])
        self.assertEqual(schedule_minima_failures(ts["sessions"], ns["sessions"], target=True, profile="ci-small"), [])
        self.assertTrue(schedule_minima_failures(ts["sessions"], ns["sessions"]))
        dev_rows = []
        hold_meta = {}
        train_groups = {}
        for row in ns["sessions"]:
            if row["split"] in ("train", "calibration"):
                dev_rows.append({"label": "normal", "split": row["split"], "group_id": row["dev_group"], "round": row["round"]})
            else:
                hold_meta[row["session_id"]] = {"label": "normal", "round": row["round"], "dev_group": row["dev_group"]}
        for row in ts["sessions"]:
            if row["split"] == "train":
                dev_rows.append({"label": "tunnel", "split": "train", "group_id": row["dev_group"], "round": row["round"]})
                train_groups[row["dev_group"]] = {"candidate": row["candidate"], "workload": row["workload"]}
            else:
                hold_meta[row["session_id"]] = {"label": "tunnel", "round": row["round"], "candidate": row["candidate"], "workload": row["workload"]}
        self.assertEqual(gate_minima_failures(dev_rows, hold_meta, train_groups, evaluation_profile="ci-small"), [])
        self.assertTrue(gate_minima_failures(dev_rows, hold_meta, train_groups))
        missing_map = gate_minima_failures(dev_rows, hold_meta, None, evaluation_profile="ci-small")
        self.assertTrue(any("train_group_map missing" in x for x in missing_map))
        target_gid = next(g for g, v in train_groups.items() if v == {"candidate": "S2", "workload": "W1"})
        rows_short = list(dev_rows)
        idx = next(i for i, r in enumerate(rows_short) if r.get("label") == "tunnel" and r.get("split") == "train" and r.get("group_id") == target_gid)
        rows_short.pop(idx)
        fails = gate_minima_failures(rows_short, hold_meta, train_groups, evaluation_profile="ci-small")
        self.assertTrue(any("train S2/W1 n=14 < 15" in x for x in fails), fails)
        cal_idx = next(i for i, r in enumerate(dev_rows) if r["label"] == "normal" and r["split"] == "calibration")
        rows_low_cal = list(dev_rows); rows_low_cal.pop(cal_idx)
        fails = gate_minima_failures(rows_low_cal, hold_meta, train_groups, evaluation_profile="ci-small")
        self.assertTrue(any("calibration negatives 599 < 600" in x for x in fails), fails)
        hold_short = dict(hold_meta)
        nk = next(k for k, m in hold_short.items() if m["label"] == "normal")
        hold_short.pop(nk)
        fails = gate_minima_failures(dev_rows, hold_short, train_groups, evaluation_profile="ci-small")
        self.assertTrue(any("normal holdout 599 < 600" in x for x in fails), fails)

    def test_primary_model_check_binds_evaluation_profile_and_alpha_grid(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "model-meta.json"
            base = {"model_type": "lightgbm", "gate_eligible": True, "cv_folds": 5, "cv_folds_requested": 5,
                    "search_evals": 24, "feature_names_sha256": FEATURE_NAMES_SHA256,
                    "evaluation_profile": "ci-small", "calibration_alpha_grid": [0.05, 0.10],
                    "thresholds": {"0.050": 0.5, "0.100": 0.4}, "gate_eligibility_failures": []}
            write_json(p, base)
            thr = {"0.050": 0.5, "0.100": 0.4}
            ok = _primary_model_check(p, thr, 1e-9, evaluation_profile="ci-small")
            self.assertTrue(ok["gate_eligible"], ok)
            wrong = _primary_model_check(p, thr, 1e-9, evaluation_profile="standard")
            self.assertFalse(wrong["gate_eligible"])
            self.assertTrue(any("evaluation_profile" in f for f in wrong["failures"]), wrong["failures"])
            bad_thr = _primary_model_check(p, {"0.050": 0.51, "0.100": 0.4}, 1e-9, evaluation_profile="ci-small")
            self.assertFalse(bad_thr["gate_eligible"])
            self.assertTrue(any("threshold 0.050" in f for f in bad_thr["failures"]), bad_thr["failures"])
            bad_grid = dict(base); bad_grid["calibration_alpha_grid"] = [0.001, 0.01]; write_json(p, bad_grid)
            self.assertFalse(_primary_model_check(p, None, 1e-9, evaluation_profile="ci-small")["gate_eligible"])
            legacy = dict(base); legacy.pop("evaluation_profile"); legacy.pop("calibration_alpha_grid")
            legacy["thresholds"] = {"0.001": 0.5, "0.010": 0.4}; write_json(p, legacy)
            self.assertTrue(_primary_model_check(p, {"0.001": 0.5, "0.010": 0.4}, 1e-9)["gate_eligible"])

    def test_train_evaluate_ci_small_alpha_grid_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            def feat(sid, tunnel):
                vals = [0.0] * len(FEATURE_NAMES); vals[0] = 100.0 if tunnel else 1.0
                row = {"session_id": sid, "extractor_version": FEATURE_VERSION,
                       "feature_names_sha256": FEATURE_NAMES_SHA256, "features": vals}
                validate_feature_row(row); return row
            dev_rows = []; blind_rows = []; hold_meta = {}
            for i in range(30):
                r = feat(f"train-n-{i}", False); r.update({"label": "normal", "split": "train", "group_id": "NG-web", "round": i % 5})
                dev_rows.append(r)
            for i in range(30):
                r = feat(f"train-t-{i}", True); r.update({"label": "tunnel", "split": "train", "group_id": "TG-s2w1", "round": i % 5})
                dev_rows.append(r)
            for i in range(20):
                r = feat(f"cal-n-{i}", False); r.update({"label": "normal", "split": "calibration", "group_id": "NG-web", "round": 0})
                dev_rows.append(r)
            for i in range(10):
                r = feat(f"hold-n-{i}", False); blind_rows.append(r)
                hold_meta[r["session_id"]] = {"label": "normal", "round": 5, "dev_group": "NG-web", "split": "holdout"}
            for i in range(10):
                r = feat(f"hold-t-{i}", True); blind_rows.append(r)
                hold_meta[r["session_id"]] = {"label": "tunnel", "round": 5, "candidate": "S2", "workload": "W1", "split": "holdout"}
            devp = d / "dev.jsonl"; blindp = d / "blind.jsonl"
            write_jsonl(devp, dev_rows); write_jsonl(blindp, blind_rows)
            model_dir = d / "model-ci-small"
            meta = train_primary(devp, model_dir, search_evals=1, seed=1, allow_fallback=True, n_folds=2, n_jobs=1,
                                 evaluation_profile="ci-small")
            self.assertEqual(meta["evaluation_profile"], "ci-small")
            self.assertEqual(meta["calibration_alpha_grid"], [0.05, 0.10])
            self.assertEqual(set(meta["thresholds"]), {"0.050", "0.100"})
            res = evaluate_model(model_dir, devp, blindp, hold_meta, d / "eval-ci-small", replicates=5, seed=1,
                                 enforce_minima=False, gate_requested=False)
            self.assertEqual(res["evaluation_profile"], "ci-small")
            self.assertEqual(res["gate_status"], "C1_CI_SMALL_NOT_A_GATE")
            self.assertEqual(res["alpha_grid"], [0.05, 0.10])
            self.assertEqual(set(res["thresholds"]), {"0.050", "0.100"})
            self.assertEqual(set(res["delta_U2_minus_S2"]), {"0.050", "0.100"})
            self.assertEqual(set(res["normal_holdout_fpr"]), {"0.050", "0.100"})
            with self.assertRaisesRegex(C1Error, "differs from model metadata profile"):
                evaluate_model(model_dir, devp, blindp, hold_meta, d / "eval-wrong", replicates=2, seed=1,
                               evaluation_profile="standard")
            model_std = d / "model-standard"
            meta_std = train_primary(devp, model_std, search_evals=1, seed=1, allow_fallback=True, n_folds=2, n_jobs=1)
            self.assertEqual(meta_std["evaluation_profile"], "standard")
            self.assertEqual(meta_std["calibration_alpha_grid"], [0.001, 0.01])
            self.assertEqual(set(meta_std["thresholds"]), {"0.001", "0.010"})


class GateDefaultsTests(unittest.TestCase):
    def test_default_schedule_meets_target_minima_with_clean_round_splits(self):
        ts = make_tunnel_schedule("unit-target", rounds=15, per_cell_per_round=8, seed=1)
        ns = make_normal_schedule("unit-target", total=50000, rounds=15, seed=1)
        self.assertEqual(len(ts["sessions"]), 1440)
        self.assertEqual(len(ns["sessions"]), 50000)
        self.assertEqual(schedule_minima_failures(ts["sessions"], ns["sessions"], target=True), [])
        round_splits = defaultdict(set)
        for row in ns["sessions"]:
            round_splits[row["round"]].add(row["split"])
        self.assertEqual(len(round_splits), 15)
        self.assertTrue(all(len(v) == 1 for v in round_splits.values()))
        total_by_split = defaultdict(int)
        for row in ns["sessions"]:
            total_by_split[row["split"]] += 1
        self.assertEqual(dict(total_by_split), {"train": 30000, "calibration": 10000, "holdout": 10000})


def _tiny_adjudication_fixture(tdp, normal_score=0.2, cal_values=None, omit_cal=None, extra_thresholds=None):
    ts = make_tunnel_schedule("unit-adj-t", rounds=3, per_cell_per_round=2, seed=9)
    ns = make_normal_schedule("unit-adj-n", total=50, rounds=5, seed=9)
    features = {}
    for row in ts["sessions"] + ns["sessions"]:
        sid = row["session_id"]
        features[sid] = _feature_row(sid)
    build_packages(tdp / "pkg", ts, ns, features, gate_status="NOT_A_GATE")
    labels = json.loads(read_json(tdp / "pkg/custodian-only/holdout-labels.sealed.json")["data"])["labels"]
    scores = []
    for sid, m in labels.items():
        if m["label"] == "normal":
            sc = normal_score
        elif m["candidate"] == "U2":
            sc = 0.95
        else:
            sc = 0.5
        scores.append({"session_id": sid, "score": sc})
    write_jsonl(tdp / "holdout-scores.jsonl", scores)
    dev_rows = read_jsonl(tdp / "pkg/development-D/features.jsonl")
    cal_rows = [r for r in dev_rows if r["split"] == "calibration"]
    cal_values = cal_values or {"evaluator": 0.6, "r1": 0.6, "r2": 0.6}
    omit_cal = set(omit_cal or [])
    sources = {}
    for name in ("evaluator", "r1", "r2"):
        cfg = {"scores": str(tdp / "holdout-scores.jsonl")}
        if name not in omit_cal:
            cpath = tdp / f"{name}-cal.jsonl"
            write_jsonl(cpath, [{"session_id": r["session_id"], "score": cal_values[name]} for r in cal_rows])
            cfg["calibration_scores"] = str(cpath)
        if extra_thresholds and name in extra_thresholds:
            cfg["thresholds"] = extra_thresholds[name]
        sources[name] = cfg
    return sources, str(tdp / "pkg/development-D/features.jsonl"), labels, cal_rows


def _full_minima_adjudication_fixture(tdp):
    ts = make_tunnel_schedule("full-adj-t", rounds=15, per_cell_per_round=4, seed=3)
    ns = make_normal_schedule("full-adj-n", total=30000, rounds=15, seed=3)
    assert len(ts["sessions"]) == 720
    # 30 train + 30 holdout per cell; exactly one anonymous train group per cell.
    zeros = [0.0] * len(FEATURE_NAMES)
    features = {r["session_id"]: {"session_id": r["session_id"], "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": zeros} for r in ts["sessions"] + ns["sessions"]}
    build_packages(tdp / "pkg", ts, ns, features, gate_status="NOT_A_GATE")
    payload = json.loads(read_json(tdp / "pkg/custodian-only/holdout-labels.sealed.json")["data"])
    labels = payload["labels"]
    train_group_map = payload["train_group_map"]
    hold_scores = []
    for sid, m in labels.items():
        if m["label"] == "normal":
            sc = 0.2
        elif m["candidate"] == "U2":
            sc = 0.95
        else:
            sc = 0.5
        hold_scores.append({"session_id": sid, "score": sc})
    write_jsonl(tdp / "holdout-scores.jsonl", hold_scores)
    dev_rows = read_jsonl(tdp / "pkg/development-D/features.jsonl")
    cal_rows = [r for r in dev_rows if r["split"] == "calibration"]
    write_jsonl(tdp / "cal-scores.jsonl", [{"session_id": r["session_id"], "score": 0.6} for r in cal_rows])
    sources = {name: {"scores": str(tdp / "holdout-scores.jsonl"), "calibration_scores": str(tdp / "cal-scores.jsonl")} for name in ("evaluator", "r1", "r2")}
    thr = calibrate_threshold([0.6] * len(cal_rows), 0.001)
    meta = {
        "model_type": "lightgbm", "gate_eligible": True, "cv_folds": 5, "cv_folds_requested": 5,
        "search_evals": 24, "feature_names_sha256": FEATURE_NAMES_SHA256,
        "thresholds": {"0.001": thr, "0.010": calibrate_threshold([0.6] * len(cal_rows), 0.01)},
        "gate_eligibility_failures": [],
    }
    meta_path = tdp / "model-meta.json"
    write_json(meta_path, meta)
    return tdp, str(tdp / "pkg/development-D/features.jsonl"), labels, sources, meta_path, train_group_map


class AdjudicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Build the full-minima fixture once (30k normal + 720 tunnel rows).
        cls._full_td = tempfile.TemporaryDirectory()
        cls._full = _full_minima_adjudication_fixture(Path(cls._full_td.name))

    @classmethod
    def tearDownClass(cls):
        cls._full_td.cleanup()

    def test_tiny_fixture_reproduces_but_gate_clause_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sources, dev, labels, cal_rows = _tiny_adjudication_fixture(tdp)
            out = adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=20, seed=1, allow_small_nongate=True)
            rep = out["r1_reproduction"]
            self.assertTrue(rep["scores_match"])
            self.assertTrue(rep["thresholds_match"])
            self.assertTrue(rep["calibration_scores_match"])
            self.assertTrue(rep["metrics_match"])
            self.assertTrue(rep["all_match"])
            self.assertTrue(out["all_present_sources_pass"])
            self.assertFalse(out["gate_redteam_clause_supported"])
            self.assertEqual(out["adjudication_status"], "NOT_PROVEN_BLOCKED")
            self.assertEqual(out["gate_status"], "C1_NOT_PROVEN_BLOCKED")
            self.assertNotIn("AWAIT", out["gate_status"])
            self.assertFalse(out["bootstrap_replicates_sufficient"])
            self.assertTrue(out["nongate_engineering_path"])
            self.assertTrue(any("bootstrap replicates" in x for x in out["gate_readiness_failures"]))
            self.assertTrue(out["gate_minima_failures"])
            self.assertFalse(out["primary_model_gate_check"]["gate_eligible"])
            self.assertTrue(any("primary model metadata not supplied" in x for x in out["gate_readiness_failures"]))
            self.assertAlmostEqual(out["sources"]["evaluator"]["delta_U2_minus_S2"]["0.010"]["point"], 1.0)
            self.assertAlmostEqual(out["sources"]["r2"]["delta_U2_minus_S2"]["0.010"]["point"], 1.0)

    def test_r1_threshold_fpr_mismatch_blocks_even_if_scores_match(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sources, dev, labels, _ = _tiny_adjudication_fixture(tdp, normal_score=0.85, cal_values={"evaluator": 0.9, "r1": 0.8, "r2": 0.6})
            out = adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=20, seed=1, allow_small_nongate=True)
            rep = out["r1_reproduction"]
            self.assertTrue(rep["scores_match"])
            self.assertFalse(rep["thresholds_match"])
            self.assertFalse(rep["calibration_scores_match"])
            self.assertFalse(rep["metrics_match"])
            self.assertFalse(rep["all_match"])
            self.assertNotEqual(out["sources"]["evaluator"]["normal_holdout_fpr"]["0.001"]["rate"], out["sources"]["r1"]["normal_holdout_fpr"]["0.001"]["rate"])
            self.assertTrue(out["all_present_sources_pass"])
            self.assertFalse(out["gate_redteam_clause_supported"])
            self.assertTrue(any("R1 reproduction mismatch" in x for x in out["gate_readiness_failures"]))

    def test_calibration_scores_required_not_fixed_thresholds(self):
        for omitted in ("evaluator", "r1", "r2"):
            with self.subTest(omitted=omitted), tempfile.TemporaryDirectory() as td:
                tdp = Path(td)
                sources, dev, labels, _ = _tiny_adjudication_fixture(tdp, omit_cal={omitted}, extra_thresholds={omitted: {"0.001": 0.9, "0.010": 0.9}})
                with self.assertRaisesRegex(C1Error, "calibration_scores"):
                    adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=5, seed=1, allow_small_nongate=True)

    def test_supplied_threshold_inconsistent_with_calibration_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sources, dev, labels, _ = _tiny_adjudication_fixture(tdp, extra_thresholds={"evaluator": {"0.001": 0.9, "0.010": 0.9}})
            with self.assertRaisesRegex(C1Error, "inconsistent"):
                adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=5, seed=1, allow_small_nongate=True)

    def test_full_minima_fixture_can_support_gate_clause_only_at_10k_replicates(self):
        tdp, dev, labels, sources, meta_path, train_group_map = self._full
        out = adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=DEFAULT_BOOTSTRAP_REPLICATES, seed=1, model_meta_path=meta_path, train_group_map=train_group_map)
        self.assertEqual(out["gate_minima_failures"], [])
        self.assertTrue(out["bootstrap_replicates_sufficient"])
        self.assertFalse(out["nongate_engineering_path"])
        self.assertTrue(out["primary_model_gate_check"]["gate_eligible"])
        self.assertTrue(out["r1_reproduction"]["all_match"])
        self.assertTrue(all(v["criterion_lower_gt_zero_both_alphas"] for v in out["sources"].values()))
        self.assertTrue(out["gate_redteam_clause_supported"])
        self.assertEqual(out["gate_status"], "C1_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF")
        # Metrics fixture is mechanics only; lead still signs; no gate run was executed.

    def test_sub_10k_replicates_fail_closed_or_never_support_clause(self):
        tdp, dev, labels, sources, meta_path, train_group_map = self._full
        with self.assertRaisesRegex(C1Error, "at least 10000"):
            adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=10, seed=1, model_meta_path=meta_path, train_group_map=train_group_map)
        out = adjudicate_redteam(dev, labels, sources, tdp / "adj.json", replicates=10, seed=1, model_meta_path=meta_path, train_group_map=train_group_map, allow_small_nongate=True)
        self.assertFalse(out["gate_redteam_clause_supported"])
        self.assertFalse(out["bootstrap_replicates_sufficient"])
        self.assertTrue(out["nongate_engineering_path"])
        self.assertEqual(out["gate_status"], "C1_NOT_PROVEN_BLOCKED")
        self.assertEqual(out["adjudication_status"], "NOT_PROVEN_BLOCKED")
        self.assertNotIn("AWAIT", out["gate_status"])
        self.assertNotIn("AWAIT", out["adjudication_status"])
        self.assertTrue(any("bootstrap replicates" in x for x in out["gate_readiness_failures"]))

    def test_unbalanced_or_missing_train_group_map_rejected(self):
        tdp, dev, labels, sources, meta_path, train_group_map = self._full
        dev_rows = read_jsonl(dev)
        self.assertEqual(gate_minima_failures(dev_rows, labels, train_group_map), [])
        self.assertTrue(any("train_group_map missing" in x for x in gate_minima_failures(dev_rows, labels, None)))
        target_gid = next(g for g, v in train_group_map.items() if v == {"candidate": "S2", "workload": "W1"})
        removed = False
        unbalanced = []
        for r in dev_rows:
            if not removed and r["label"] == "tunnel" and r["split"] == "train" and str(r["group_id"]) == target_gid:
                removed = True
                continue
            unbalanced.append(r)
        self.assertTrue(removed)
        failures = gate_minima_failures(unbalanced, labels, train_group_map)
        self.assertTrue(any("train S2/W1 n=29 < 30" in x for x in failures), failures)
        self.assertTrue(any("unbalanced tunnel train counts" in x for x in failures), failures)
        # Tampering the mapping to add a second group for one cell is also rejected.
        bad_map = dict(train_group_map)
        bad_map["TG-extra"] = {"candidate": "S2", "workload": "W1"}
        extra_failures = gate_minima_failures(dev_rows, labels, bad_map)
        self.assertTrue(any("S2/W1 requires exactly one" in x for x in extra_failures), extra_failures)

    def test_ci_small_adjudication_uses_050_100_and_distinct_labels(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sources, dev, labels, _ = _tiny_adjudication_fixture(tdp)
            out = adjudicate_redteam(dev, labels, sources, tdp / "adj-ci-small.json", replicates=10, seed=1,
                                     allow_small_nongate=True, evaluation_profile="ci-small")
            self.assertEqual(out["evaluation_profile"], "ci-small")
            self.assertIn("CI-small", out["profile_notice"])
            self.assertEqual(out["gate_status"], "C1_CI_SMALL_NOT_PROVEN_BLOCKED")
            self.assertEqual(out["adjudication_status"], "C1_CI_SMALL_NOT_PROVEN_BLOCKED")
            self.assertEqual(out["alpha_grid"], [0.05, 0.10])
            ev = out["sources"]["evaluator"]
            self.assertEqual(set(ev["thresholds"]), {"0.050", "0.100"})
            self.assertEqual(set(ev["delta_U2_minus_S2"]), {"0.050", "0.100"})
            self.assertEqual(set(ev["normal_holdout_fpr"]), {"0.050", "0.100"})
            self.assertNotIn("0.001", ev["delta_U2_minus_S2"])
            self.assertTrue(out["gate_minima_failures"])
            self.assertFalse(out["gate_redteam_clause_supported"])
            # A ci-small model meta whose alpha grid/thresholds match makes only the model check pass;
            # minima, replicates and independent sign-off remain fail-closed.
            meta = {"model_type": "lightgbm", "gate_eligible": True, "cv_folds": 5, "cv_folds_requested": 5,
                    "search_evals": 24, "feature_names_sha256": FEATURE_NAMES_SHA256,
                    "evaluation_profile": "ci-small", "calibration_alpha_grid": [0.05, 0.10],
                    "thresholds": dict(ev["thresholds"]), "gate_eligibility_failures": []}
            meta_path = tdp / "model-meta-ci-small.json"; write_json(meta_path, meta)
            out2 = adjudicate_redteam(dev, labels, sources, tdp / "adj-ci-small-model.json", replicates=10, seed=1,
                                      allow_small_nongate=True, model_meta_path=meta_path,
                                      evaluation_profile="ci-small")
            self.assertTrue(out2["primary_model_gate_check"]["gate_eligible"], out2["primary_model_gate_check"])
            self.assertFalse(out2["gate_redteam_clause_supported"])
            self.assertEqual(out2["gate_status"], "C1_CI_SMALL_NOT_PROVEN_BLOCKED")
            # The same model metadata cannot silently pass when the caller selects the standard profile.
            out3 = adjudicate_redteam(dev, labels, sources, tdp / "adj-ci-small-mismatch.json", replicates=5, seed=1,
                                      allow_small_nongate=True, model_meta_path=meta_path, evaluation_profile="standard")
            self.assertFalse(out3["primary_model_gate_check"]["gate_eligible"])
            self.assertTrue(any("evaluation_profile" in f for f in out3["primary_model_gate_check"]["failures"]))
            self.assertEqual(out3["gate_status"], "C1_NOT_PROVEN_BLOCKED")


class EncryptionCustodyTests(unittest.TestCase):
    class _FakeFernet:
        def __init__(self, key):
            self.key = bytes(key)
        def encrypt(self, data):
            return b"FAKE|" + base64.urlsafe_b64encode(self.key + b"|" + data)
        def decrypt(self, token):
            raw = base64.urlsafe_b64decode(token.split(b"|", 1)[1])
            key, sep, data = raw.partition(b"|")
            if not sep or key != self.key:
                raise ValueError("bad key")
            return data

    def _fake_modules(self):
        fake_crypto = types.ModuleType("cryptography")
        fake_fernet = types.ModuleType("cryptography.fernet")
        fake_fernet.Fernet = self._FakeFernet
        fake_crypto.fernet = fake_fernet
        return {"cryptography": fake_crypto, "cryptography.fernet": fake_fernet}

    def test_encrypted_bundle_readable_by_cli_with_env_key(self):
        from c1.cli import load_custodian_labels
        ts, ns, features = _make_small_schedule("unit-enc")
        key_hex = "11" * 32
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(sys.modules, self._fake_modules()):
            tdp = Path(td)
            man = build_packages(tdp / "pkg", ts, ns, features, encrypt=True, custodian_key_hex=key_hex, gate_status="NOT_A_GATE")
            self.assertTrue(man["custodian_bundle_encrypted"])
            sealed_path = tdp / "pkg/custodian-only/holdout-labels.sealed.json"
            sealed = read_json(sealed_path)
            self.assertTrue(sealed["encrypted"])
            self.assertNotIn("data", sealed)
            expected = decrypt_custodian_bundle(sealed, key_hex)["labels"]
            self.assertTrue(expected)
            with mock.patch.dict(os.environ, {"C1_CUSTODIAN_KEY_HEX": key_hex}):
                got = load_custodian_labels(sealed_path)
            self.assertEqual(set(got), set(expected))
            self.assertEqual(got, expected)
            with self.assertRaises(C1Error):
                load_custodian_labels(sealed_path, key_hex=None)
            with self.assertRaises(C1Error):
                load_custodian_labels(sealed_path, key_hex="22" * 32)

    def test_encrypted_bundle_fails_closed_without_cryptography(self):
        from c1.cli import load_custodian_labels
        ts, ns, features = _make_small_schedule("unit-enc-missing")
        key_hex = "11" * 32
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            with mock.patch.dict(sys.modules, self._fake_modules()):
                build_packages(tdp / "pkg", ts, ns, features, encrypt=True, custodian_key_hex=key_hex, gate_status="NOT_A_GATE")
            with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.fernet": None}):
                with self.assertRaises(C1Error):
                    load_custodian_labels(tdp / "pkg/custodian-only/holdout-labels.sealed.json", key_hex=key_hex)


@unittest.skipUnless(os.environ.get("C1_SLOW_TESTS") == "1", "set C1_SLOW_TESTS=1 for local target/workload and mechanics tests")
class LocalMechanicsTests(unittest.TestCase):
    def test_real_workloads_direct_target(self):
        from c1.target import TargetServer
        from c1.target import pattern_digest
        from c1.workloads import DirectTcpAdapter, run_workload
        with TargetServer() as srv:
            adapter = DirectTcpAdapter()
            r2 = run_workload("W2", adapter, srv.host, srv.port, seed=1)
            self.assertTrue(r2["completed"], r2["errors"])
            self.assertTrue(r2["integrity_ok"])
            self.assertEqual(r2["flow_count"], 100)
            r5 = run_workload("W5", adapter, srv.host, srv.port, seed=1)
            self.assertTrue(r5["completed"], r5["errors"])
            self.assertTrue(r5["integrity_ok"])
            self.assertEqual(r5["flow_count"], 8)
            r3 = run_workload("W3", adapter, srv.host, srv.port, seed=1)
            self.assertTrue(r3["completed"], r3["errors"])
            self.assertTrue(r3["integrity_ok"])
            self.assertEqual(r3["bytes_sent"], 1024 * 1024)
            self.assertEqual(r3["bytes_received"], 1024 * 1024)
            self.assertEqual(r3["flow_count"], 1)
            self.assertEqual(r3["flows"][0]["digests"]["upload_sink_sent_sha256"], pattern_digest(2, 1024 * 1024))

    def test_synthetic_dryrun_smoke(self):
        from c1.mechanics import mechanics_dryrun
        with tempfile.TemporaryDirectory() as td:
            s = mechanics_dryrun(td, scenario="null_control", rounds=5, per_cell_per_round=2, normal_total=60, replicates=10, search_evals=1, raw_sample_per_kind=1)
            self.assertEqual(s["gate_status"], "NOT_A_GATE")
            self.assertTrue(s["non_gate_assertions"]["synthetic_only"])


if __name__ == "__main__":
    unittest.main()
