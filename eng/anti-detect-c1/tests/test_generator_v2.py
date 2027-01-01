"""Generator v2 tests: session-level shared bidirectional token-bucket caps."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from c1.common import (
    C1Error, NORMAL_PROFILES, NORMAL_RATE_BURST_BYTES, NORMAL_RATE_CAP_VERSION,
    NORMAL_RATE_CAPS_MBPS, write_json,
)
from c1.campaign import _validated_rate_caps, plan_campaign
from c1.normal import run_normal_profile
from c1.target import TargetServer, UdpEchoServer
from c1.workloads import DirectTcpAdapter, SessionTokenBucket


class GeneratorV2UnitTests(unittest.TestCase):
    def test_frozen_caps_match_plan_r2_and_budget(self):
        self.assertEqual(NORMAL_RATE_CAP_VERSION, "normal-shared-bucket-v2")
        self.assertEqual(NORMAL_RATE_CAPS_MBPS, {"web": 0.35, "streaming": 0.45, "bulk": 0.40, "conferencing": 0.25, "api": 0.40})
        self.assertAlmostEqual(sum(NORMAL_RATE_CAPS_MBPS.values()) / 5.0, 0.37, places=12)
        for profile, cap in NORMAL_RATE_CAPS_MBPS.items():
            self.assertGreaterEqual(cap, 0.2)
            self.assertLessEqual(cap, 0.5)
        target_bytes = sum(cap * 1_000_000.0 / 8.0 * 30.0 * 10000 for cap in NORMAL_RATE_CAPS_MBPS.values())
        min_bytes = target_bytes * 0.6
        self.assertAlmostEqual(target_bytes / 1e9, 69.375, places=6)
        self.assertAlmostEqual(min_bytes / 1e9, 41.625, places=6)
        self.assertEqual(NORMAL_RATE_BURST_BYTES, 8192)

    def test_bucket_deadline_denial_and_direction_accounting(self):
        bucket = SessionTokenBucket(50_000.0, 8192)
        start = time.monotonic()
        self.assertTrue(bucket.acquire(8192, deadline=start + 1.0, direction="tx"))
        before = bucket.total_consumed
        self.assertFalse(bucket.acquire(8192, deadline=time.monotonic() + 0.01, direction="rx"))
        self.assertEqual(bucket.total_consumed, before)
        self.assertGreaterEqual(bucket.deadline_denied, 1)
        self.assertTrue(bucket.acquire(8192, deadline=time.monotonic() + 0.5, direction="rx"))
        self.assertGreaterEqual(time.monotonic() - start, 0.14)
        snap = bucket.snapshot()
        self.assertEqual(snap["bytes_tx"], 8192)
        self.assertEqual(snap["bytes_rx"], 8192)
        self.assertEqual(snap["total_consumed"], 16384)
        with self.assertRaises(ValueError):
            bucket.acquire(8193, deadline=time.monotonic() + 1.0, direction="tx")

    def test_concurrent_shared_bucket_bounds_total_across_directions(self):
        rate = 20_000.0
        bucket = SessionTokenBucket(rate, 1024)
        errors = []
        def worker(idx: int) -> None:
            end = time.monotonic() + 0.45
            direction = "tx" if idx % 2 == 0 else "rx"
            try:
                while time.monotonic() < end:
                    if not bucket.acquire(512, deadline=end, direction=direction):
                        break
            except Exception as exc:  # pragma: no cover
                errors.append(exc)
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(errors, [])
        snap = bucket.snapshot()
        self.assertGreater(snap["bytes_tx"], 0)
        self.assertGreater(snap["bytes_rx"], 0)
        self.assertGreater(snap["total_consumed"], 0)
        self.assertLessEqual(snap["total_consumed"], rate * snap["elapsed_s"] + 1024 + 1e-6)
        self.assertAlmostEqual(snap["total_consumed"], snap["bytes_tx"] + snap["bytes_rx"], places=9)

    def test_campaign_rate_caps_frozen_and_mismatch_rejected(self):
        self.assertEqual(_validated_rate_caps({}), NORMAL_RATE_CAPS_MBPS)
        self.assertEqual(_validated_rate_caps({"rate_caps_mbps": dict(NORMAL_RATE_CAPS_MBPS)}), NORMAL_RATE_CAPS_MBPS)
        bad = dict(NORMAL_RATE_CAPS_MBPS); bad["web"] = 0.50
        with self.assertRaises(C1Error):
            _validated_rate_caps({"rate_caps_mbps": bad})
        with self.assertRaises(C1Error):
            _validated_rate_caps({"rate_caps_mbps": {"web": 0.35}})
        # plan records the frozen caps/version for both omitted and explicit matching manifest
        with tempfile.TemporaryDirectory() as td:
            man = {
                "run_id": "unit-genv2", "mode": "non_gate", "gate_status": "NOT_A_GATE",
                "platform": {"os": "linux-x64"}, "target": {"host": "127.0.0.1", "port": 9000},
                "candidates": {"S2": {"proxy_host": "127.0.0.1", "proxy_port": 1080, "launch_cmd": ["true"], "env": {}}},
                "tunnel": {"candidates": ["S2"], "workloads": ["W1"], "rounds": 1, "per_cell_per_round": 2, "seed": 7},
                "normal": {"total": 10, "rounds": 5, "seed": 7, "profiles": ["web", "streaming", "api"], "observation_s": 30, "rate_caps_mbps": dict(NORMAL_RATE_CAPS_MBPS)},
            }
            mp = Path(td) / "manifest.json"; write_json(mp, man)
            plan = plan_campaign(mp, Path(td) / "plan")
            self.assertEqual(plan["normal_rate_cap_version"], NORMAL_RATE_CAP_VERSION)
            self.assertEqual(plan["normal_rate_caps_mbps"], NORMAL_RATE_CAPS_MBPS)
            self.assertEqual(plan["gate_status"], "NOT_A_GATE")
            bad_man = dict(man); bad_man["normal"] = dict(man["normal"], rate_caps_mbps=dict(NORMAL_RATE_CAPS_MBPS, bulk=0.50))
            mp2 = Path(td) / "bad.json"; write_json(mp2, bad_man)
            with self.assertRaises(C1Error):
                plan_campaign(mp2, Path(td) / "badplan")

    def test_campaign_manifest_example_is_nongate_and_plans_cleanly(self):
        root = Path(__file__).resolve().parents[1]
        example_path = root / "campaign-manifest.example.json"
        example = json.loads(example_path.read_text(encoding="utf-8"))
        self.assertEqual(example["mode"], "non_gate")
        self.assertEqual(example["gate_status"], "NOT_A_GATE")
        self.assertIsNone(example["capture"]["isolation"])
        # The old `_gate_required_after_approval` pseudo-block mixed stale brand/hash fields into a
        # non-gate template; it must not come back in a form that reads like a gate manifest/approval.
        self.assertNotIn("_gate_required_after_approval", example)
        self.assertIn("c1.gate", example["_gate_manifest_note"])
        self.assertIn("not", example["_gate_manifest_note"].lower())
        with tempfile.TemporaryDirectory() as td:
            plan = plan_campaign(example_path, Path(td) / "plan")
        self.assertEqual(plan["mode"], "non_gate")
        self.assertEqual(plan["gate_status"], "NOT_A_GATE")
        self.assertTrue(plan["schedule_meets_gate_minima"])
        self.assertEqual(plan["schedule_target_failures"], [])
        self.assertEqual(plan["schedule_minimum_failures"], [])
        self.assertEqual(plan["normal_rate_cap_version"], NORMAL_RATE_CAP_VERSION)
        self.assertEqual(plan["normal_rate_caps_mbps"], NORMAL_RATE_CAPS_MBPS)


class GeneratorV2MechanicsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tcp = TargetServer("127.0.0.1", 0).start()
        cls.udp = UdpEchoServer("127.0.0.1", 0).start()

    @classmethod
    def tearDownClass(cls):
        cls.tcp.stop()
        cls.udp.stop()

    def test_all_five_profiles_complete_under_shared_bidirectional_caps(self):
        durations = {"web": 3.5, "streaming": 6.0, "bulk": 2.0, "conferencing": 2.0, "api": 2.0}
        for profile in NORMAL_PROFILES:
            duration = durations[profile]
            cap = NORMAL_RATE_CAPS_MBPS[profile]
            rate = cap * 1_000_000.0 / 8.0
            with self.subTest(profile=profile):
                r = run_normal_profile(
                    profile, DirectTcpAdapter(), self.tcp.host, self.tcp.port,
                    seed=20261231, duration_s=duration,
                    udp_host=self.udp.host, udp_port=self.udp.port,
                )
                self.assertTrue(r["completed"], f"{profile} errors={r['errors']}")
                self.assertTrue(r["integrity_ok"])
                self.assertEqual(r["errors"], [])
                self.assertEqual(r["rate_cap_version"], NORMAL_RATE_CAP_VERSION)
                self.assertAlmostEqual(r["rate_cap_mbps"], cap, places=12)
                rl = r["rate_limit"]
                self.assertAlmostEqual(rl["rate_bytes_per_s"], rate, places=6)
                self.assertEqual(rl["capacity_bytes"], NORMAL_RATE_BURST_BYTES)
                self.assertGreater(r["flows"], 0, profile)
                self.assertGreater(rl["bytes_tx"], 0, profile)
                self.assertGreater(rl["bytes_rx"], 0, profile)
                # started with a full bucket: total admitted <= rate*t + capacity (small scheduling tolerance)
                self.assertLessEqual(rl["total_consumed"], rate * (duration + 0.15) + NORMAL_RATE_BURST_BYTES)
                self.assertAlmostEqual(rl["total_consumed"], rl["bytes_tx"] + rl["bytes_rx"], places=9)
                if profile == "bulk":
                    self.assertEqual(r["flows"], 1)
                    self.assertEqual(rl["bytes_tx"], rl["bytes_rx"] + 9)  # U + <Q length> header is tx-only
                    self.assertEqual(r["bytes_total"], 2 * rl["bytes_rx"])  # payload bytes sent + echoed
                    self.assertGreater(r["bytes_total"], 0)
                elif profile == "conferencing":
                    self.assertEqual(rl["bytes_tx"], r["bytes_total"])
                    self.assertEqual(rl["bytes_rx"], r["bytes_received"])
                else:
                    # bytes_total counts only completed downloads; partial flows denied at the
                    # observation deadline may have consumed additional rx tokens.
                    self.assertGreaterEqual(rl["bytes_rx"], r["bytes_total"])
                    self.assertGreater(r["bytes_total"], 0)


if __name__ == "__main__":
    unittest.main()
