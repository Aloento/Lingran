import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from c1.common import CANDIDATES_PRIMARY, RAW_SHAPE_KEYS, WORKLOADS, read_jsonl, write_jsonl
from c1.features import (
    FEATURE_NAMES, FEATURE_NAMES_SHA256, FEATURE_VERSION, extract_feature_dict,
    extract_raw_file, feature_vector, forbidden_feature_names, validate_feature_row,
)
from c1.capture import shape_records_from_pcap_bytes
from c1.custody import build_packages, blind_check
from c1.model import alpha_key, average_precision_binary, calibrate_threshold, clopper_pearson, roc_auc_binary, search_candidates, grouped_folds
from c1.schedule import make_tunnel_schedule, make_normal_schedule, opaque_session_id, schedule_minima_failures
from c1 import __version__


def _row(sid, t, d, w, udp=False):
    return {"session_id": sid, "direction": d, "relative_time_us": t, "packet_wire_length": w, "ip_payload_length": max(0, w - 40), "udp_datagram_boundary": udp}


class FeatureTests(unittest.TestCase):
    def test_feature_schema_fixed(self):
        self.assertEqual(len(FEATURE_NAMES), 281)
        self.assertEqual(len(set(FEATURE_NAMES)), len(FEATURE_NAMES))
        self.assertEqual(FEATURE_NAMES_SHA256, __import__("c1.common", fromlist=["sha256_text"]).sha256_text("\n".join(FEATURE_NAMES)))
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
        # raw shape output contains no payload bytes/addresses
        text = json.dumps(shp["records"])
        self.assertNotIn("10.0.0", text)


class ScheduleCustodyTests(unittest.TestCase):
    def _make(self, run_id="unit-test"):
        ts = make_tunnel_schedule(run_id + "-t", rounds=2, per_cell_per_round=2, seed=7)
        ns = make_normal_schedule(run_id + "-n", total=50, rounds=2, seed=7)
        features = {}
        for row in ts["sessions"] + ns["sessions"]:
            sid = row["session_id"]
            d = extract_feature_dict([_row(sid, 0, "c2s", 100 + (hash(sid) % 50)), _row(sid, 1000, "s2c", 500)])
            features[sid] = {"session_id": sid, "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": [d[n] for n in FEATURE_NAMES]}
        return ts, ns, features

    def test_opaque_ids_and_split_balance(self):
        ts, ns, _ = self._make()
        self.assertEqual(len(ts["sessions"]), 2 * 6 * 2 * 2)
        for row in ts["sessions"]:
            self.assertNotIn(row["candidate"], row["session_id"])
            self.assertNotIn(row["workload"], row["session_id"])
        keyed = {}
        for r in ts["sessions"]:
            keyed[(r["candidate"], r["workload"], r["split"])] = keyed.get((r["candidate"], r["workload"], r["split"]), 0) + 1
        self.assertEqual(set(keyed.values()), {2})
        total_normal = len(ns["sessions"])
        self.assertEqual(total_normal, 50)
        self.assertTrue(set(r["split"] for r in ns["sessions"]) <= {"train", "calibration", "holdout"})
        fails = schedule_minima_failures(ts["sessions"], ns["sessions"], target=True)
        self.assertTrue(fails)

    def test_custody_label_strip(self):
        ts, ns, features = self._make("unit-custody")
        with tempfile.TemporaryDirectory() as td:
            man = build_packages(Path(td) / "pkg", ts, ns, features, gate_status="NOT_A_GATE")
            self.assertTrue(man["label_strip_check"]["ok"])
            self.assertFalse(man["custodian_bundle_encrypted"])
            blind = read_jsonl(Path(td) / "pkg/blind-B/features.jsonl")
            self.assertTrue(all(set(r.keys()) == {"session_id", "extractor_version", "feature_names_sha256", "features"} for r in blind))
            dev = read_jsonl(Path(td) / "pkg/development-D/features.jsonl")
            self.assertTrue(all("candidate" not in r and "workload" not in r for r in dev))
            self.assertFalse(blind_check(blind)["ok"] is False)
            with self.assertRaises(Exception):
                build_packages(Path(td) / "pkg", ts, ns, features)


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


class GateDefaultsTests(unittest.TestCase):
    def test_default_schedule_meets_target_minima(self):
        ts = make_tunnel_schedule("unit-target", rounds=15, per_cell_per_round=8, seed=1)
        ns = make_normal_schedule("unit-target", total=50000, rounds=15, seed=1)
        self.assertEqual(len(ts["sessions"]), 1440)
        self.assertEqual(len(ns["sessions"]), 50000)
        self.assertEqual(schedule_minima_failures(ts["sessions"], ns["sessions"], target=True), [])


class AdjudicationTests(unittest.TestCase):
    def test_r1_r2_positive_mechanics(self):
        from c1.common import write_json, write_jsonl
        from c1.model import adjudicate_redteam
        ts = make_tunnel_schedule("unit-adj-t", rounds=2, per_cell_per_round=2, seed=9)
        ns = make_normal_schedule("unit-adj-n", total=50, rounds=2, seed=9)
        features = {}
        for row in ts["sessions"] + ns["sessions"]:
            sid = row["session_id"]
            d = extract_feature_dict([_row(sid, 0, "c2s", 100), _row(sid, 1000, "s2c", 500)])
            features[sid] = {"session_id": sid, "extractor_version": FEATURE_VERSION, "feature_names_sha256": FEATURE_NAMES_SHA256, "features": [d[n] for n in FEATURE_NAMES]}
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            build_packages(tdp / "pkg", ts, ns, features, gate_status="NOT_A_GATE")
            from c1.common import read_json, read_jsonl
            labels = json.loads(read_json(tdp / "pkg/custodian-only/holdout-labels.sealed.json")["data"])["labels"]
            scores = []
            for sid, m in labels.items():
                if m["label"] == "normal": sc = 0.2
                elif m["candidate"] == "U2": sc = 0.95
                else: sc = 0.5
                scores.append({"session_id": sid, "score": sc})
            write_jsonl(tdp / "eval-scores.jsonl", scores)
            write_jsonl(tdp / "r1-scores.jsonl", scores)
            write_jsonl(tdp / "r2-scores.jsonl", scores)
            dev = read_jsonl(tdp / "pkg/development-D/features.jsonl")
            cal = [r for r in dev if r["split"] == "calibration"]
            write_jsonl(tdp / "r2-cal.jsonl", [{"session_id": r["session_id"], "score": 0.6} for r in cal])
            sources = {
                "evaluator": {"scores": str(tdp / "eval-scores.jsonl"), "thresholds": {"0.001": 0.9, "0.010": 0.9}},
                "r1": {"scores": str(tdp / "r1-scores.jsonl"), "thresholds": {"0.001": 0.9, "0.010": 0.9}},
                "r2": {"scores": str(tdp / "r2-scores.jsonl"), "calibration_scores": str(tdp / "r2-cal.jsonl")},
            }
            out = adjudicate_redteam(tdp / "pkg/development-D/features.jsonl", labels, sources, tdp / "adj.json", replicates=20, seed=1)
            self.assertTrue(out["r1_reproduction"]["scores_match"])
            self.assertTrue(out["all_present_sources_pass"])
            self.assertAlmostEqual(out["sources"]["evaluator"]["delta_U2_minus_S2"]["0.010"]["point"], 1.0)
            self.assertAlmostEqual(out["sources"]["r2"]["delta_U2_minus_S2"]["0.010"]["point"], 1.0)
            self.assertFalse(out["sources"]["r1"]["delta_U2_minus_S2"]["0.001"]["lower_gt_zero"] is False)


@unittest.skipUnless(__import__("os").environ.get("C1_SLOW_TESTS") == "1", "set C1_SLOW_TESTS=1 for local target/workload and mechanics tests")
class LocalMechanicsTests(unittest.TestCase):
    def test_real_workloads_direct_target(self):
        from c1.target import TargetServer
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
            self.assertEqual(r3["bytes_sent"] + r3["bytes_received"], 3 * 1024 * 1024)

    def test_synthetic_dryrun_smoke(self):
        from c1.mechanics import mechanics_dryrun
        with tempfile.TemporaryDirectory() as td:
            s = mechanics_dryrun(td, scenario="null_control", rounds=3, per_cell_per_round=2, normal_total=60, replicates=10, search_evals=1, raw_sample_per_kind=1)
            self.assertEqual(s["gate_status"], "NOT_A_GATE")
            self.assertTrue(s["non_gate_assertions"]["synthetic_only"])


if __name__ == "__main__":
    unittest.main()
