"""Tests for runner helpers that do not need root, netem, or real processes."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import benchlib  # noqa: E402
import runner  # noqa: E402
from benchlib import Scenario, aggregate_results, builtin_adapters, make_scenarios  # noqa: E402


def _cfg(**overrides):
    values = dict(suite="netem", out_dir=Path("unused"), adapters=[], scenarios=[], upstream_bin="x", upstream_src="x")
    values.update(overrides)
    return runner.RunConfig(**values)


class FaultAnalysisTests(unittest.TestCase):
    def _blackout_report(self):
        buckets = [
            {"t_ms": i * 500, "sent": 10, "echoed": 0 if i in (7, 8) else 10}
            for i in range(20)
        ]
        echoes = [
            [3_010_000_000, 10_000_000],   # normal pre-fault echo
            [3_550_000_000, 150_000_000],  # sent before outage, arrived 50ms into it
            [4_600_000_000, 80_000_000],  # first echo sent after qdisc restore
        ]
        return {
            "measurement_begin_wall_ns": 0,
            "measurement_end_wall_ns": 10_000_000_000,
            "drain_end_wall_ns": 11_000_000_000,
            "buckets": buckets,
            "echoes": echoes,
        }

    def test_blackout_recovery_and_post_fault_delivery(self):
        metrics, detail = runner.analyze_fault(self._blackout_report(), "blackout", 3_500_000_000, 4_500_000_000)
        self.assertEqual(metrics["recovery_ms"], 100.0)
        self.assertEqual(metrics["outage_echoes"], 1)
        self.assertEqual(metrics["fault_duration_ms"], 1000.0)
        self.assertEqual(metrics["echoes_after_fault"], 1)
        self.assertEqual(metrics["post_fault_delivery_ratio"], 1.0)
        self.assertEqual(detail["post_fault_bucket_sent"], 100)
        self.assertEqual(detail["post_fault_bucket_echoed"], 100)
        self.assertEqual(detail["recovery_reference"], "qdisc_restore")

    def test_blackout_without_post_restore_echo_has_no_recovery(self):
        report = self._blackout_report()
        report["echoes"] = report["echoes"][:2]
        metrics, _ = runner.analyze_fault(report, "blackout", 3_500_000_000, 4_500_000_000)
        self.assertIsNone(metrics["recovery_ms"])
        self.assertEqual(metrics["echoes_after_fault"], 0)

    def test_blackout_requires_restore_timestamp(self):
        with self.assertRaises(runner.CaseError):
            runner.analyze_fault(self._blackout_report(), "blackout", 3_500_000_000)
        with self.assertRaises(runner.CaseError):
            runner.analyze_fault(self._blackout_report(), "meteor", 3_500_000_000, 4_500_000_000)

    def test_udp_block_ignores_stale_echoes_and_records_counter_deltas(self):
        report = {
            "measurement_begin_wall_ns": 0,
            "measurement_end_wall_ns": 26_000_000_000,
            "drain_end_wall_ns": 28_000_000_000,
            "buckets": [],
            "echoes": [
                [6_100_000_000, 60_000_000],   # sent 6.04s: in flight when UDP was blocked
                [12_050_000_000, 50_000_000],  # sent 12.0s: TCP carrier traffic
            ],
        }
        before = {"tcp_packets": 100, "tcp_bytes": 10000, "udp_chain_packets": 5, "udp_chain_bytes": 500}
        after = {"tcp_packets": 142, "tcp_bytes": 18400, "udp_chain_packets": 8, "udp_chain_bytes": 800}
        metrics, detail = runner.analyze_fault(report, "udp_block", 6_000_000_000, None, before, after)
        self.assertEqual(metrics["recovery_ms"], 6050.0)
        self.assertEqual(metrics["echoes_after_fault"], 1)
        self.assertEqual(metrics["fault_duration_ms"], 22000.0)
        self.assertEqual(metrics["tcp_forwarded_packets"], 42)
        self.assertEqual(metrics["tcp_forwarded_bytes"], 8400)
        self.assertEqual(metrics["udp_dropped_packets_after_fault"], 3)
        self.assertEqual(detail["grace_ms"], 250.0)
        self.assertEqual(detail["counter_delta"], {"tcp_packets": 42, "tcp_bytes": 8400, "udp_chain_packets": 3, "udp_chain_bytes": 300})
        self.assertEqual(before["tcp_packets"], 100)
        self.assertEqual(after["tcp_packets"], 142)
        # The stale echo proves data was in flight, but is not recovery evidence.
        self.assertIsNone(metrics["post_fault_delivery_ratio"])
        self.assertNotIn("outage_echoes", metrics)

    def test_post_fault_bucket_ratio_uses_half_open_guard(self):
        report = {
            "measurement_begin_wall_ns": 0,
            "measurement_end_wall_ns": 10_000_000_000,
            "buckets": [
                {"t_ms": 4000, "sent": 100, "echoed": 0},   # before threshold
                {"t_ms": 4500, "sent": 10, "echoed": 8},    # included
                {"t_ms": 5000, "sent": 10, "echoed": 10},   # included
                {"t_ms": 9500, "sent": 999, "echoed": 999},  # inside 1s tail guard
            ],
        }
        ratio, sent, echoed = runner._post_fault_bucket_ratio(report, 4_500_000_000)
        self.assertAlmostEqual(ratio, 18 / 20)
        self.assertEqual((sent, echoed), (20, 18))
        self.assertEqual(runner._post_fault_bucket_ratio({}, 0), (None, 0, 0))


class ProcessTests(unittest.TestCase):
    def test_process_tree_cpu_for_own_process_is_non_negative(self):
        value = runner.process_tree_cpu_seconds(os.getpid())
        self.assertIsNotNone(value)
        self.assertGreaterEqual(value, 0.0)
        self.assertEqual(runner.process_tree_cpu_seconds(-1), None)

    def test_proc_stat_parser_counts_cpu_busy_and_ignores_guest_double_counting(self):
        text = "\n".join([
            "cpu  100 0 50 800 50 0 10 0 999 999",  # guest fields are already in user/nice
            "cpu0 50 0 25 400 25 0 5 0 0 0",
            "cpu1 50 0 25 400 25 0 5 0 0 0",
            "intr 123 456",
            "ctxt 789",
        ])
        snapshot = runner.parse_proc_stat(text)
        self.assertEqual(snapshot["total_ticks"], 1010)
        self.assertEqual(snapshot["idle_iowait_ticks"], 850)
        self.assertEqual(snapshot["busy_ticks"], 160)
        self.assertEqual(snapshot["cpu_count"], 2)
        for bad in ("intr 1\n", "cpu 1 2 3\n", "cpu 1 2 3 4 5 6 7 8\n", "cpu -1 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0\n"):
            self.assertIsNone(runner.parse_proc_stat(bad), bad)

    def test_host_cpu_delta_is_busy_seconds_across_all_cpus(self):
        begin = {"total_ticks": 1000, "idle_iowait_ticks": 800, "cpu_count": 4, "hz": 100}
        end = {"total_ticks": 1600, "idle_iowait_ticks": 1200, "cpu_count": 4, "hz": 100}
        delta = runner.host_cpu_delta(begin, end)
        self.assertAlmostEqual(delta["busy_seconds"], 2.0)
        self.assertAlmostEqual(delta["total_seconds"], 6.0)
        self.assertAlmostEqual(delta["idle_iowait_seconds"], 4.0)
        self.assertEqual(delta["cpu_count"], 4)
        self.assertIsNone(runner.host_cpu_delta(None, end))
        self.assertIsNone(runner.host_cpu_delta(begin, {**end, "cpu_count": 3}))
        self.assertIsNone(runner.host_cpu_delta(begin, {**end, "total_ticks": 999}))
        self.assertIsNone(runner.host_cpu_delta(begin, {**end, "idle_iowait_ticks": 1700}))

    def test_sample_host_cpu_is_linux_only(self):
        sample = runner.sample_host_cpu()
        if sys.platform.startswith("linux"):
            self.assertIsNotNone(sample)
            self.assertGreater(sample["cpu_count"], 0)
            self.assertGreater(sample["total_ticks"], 0)
            self.assertGreater(sample["hz"], 0)
            later = runner.sample_host_cpu()
            self.assertIsNotNone(runner.host_cpu_delta(sample, later))
        else:
            self.assertIsNone(sample)

    def test_sanitize_json_replaces_non_finite_floats(self):
        payload = {"a": float("nan"), "b": [float("inf"), -float("inf"), 1.5, {"c": float("nan")}], "d": "x"}
        clean = runner.sanitize_json(payload)
        self.assertEqual(clean, {"a": None, "b": [None, None, 1.5, {"c": None}], "d": "x"})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            runner.write_json(path, {"ok": 1.0, "bad": float("nan")})
            self.assertNotIn("NaN", path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"ok": 1.0, "bad": None})

    def test_tail_shortens_long_text(self):
        text = "\n".join(f"line {i}" for i in range(100))
        short = runner.tail(text, lines=3, chars=1000)
        self.assertIn("line 99", short)
        self.assertNotIn("line 0\n", short)
        self.assertLessEqual(len(runner.tail("x" * 5000, lines=5, chars=120)), 200)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.upstream = builtin_adapters()["upstream-direct"]
        self.ours = builtin_adapters()["our-tun"]
        self.env = {"is_root": True, "netem_available": True, "tun_device": True}

    def test_capability_gaps_are_skipped_with_reasons(self):
        scenarios = {s.id: s for s in make_scenarios("netem")}
        carrier = scenarios["carrier-udp-block-auto"]
        # latest our-socks5 declares auto too; pinned yamabiko remains UDP-only.
        socks = builtin_adapters()["our-socks5"]
        yamabiko = builtin_adapters()["upstream-yamabiko"]
        auto_proxy = Scenario(id="auto-proxy", suite="netem", setting="adaptive", app="socks5-tcp", transport="auto")
        reason = runner.preflight_skip(auto_proxy, yamabiko, _cfg(), self.env)
        self.assertIn("does not support carrier", reason)
        self.assertIn("auto", reason)
        self.assertIsNone(runner.preflight_skip(auto_proxy, socks, _cfg(), self.env))
        self.assertIsNone(runner.preflight_skip(carrier, self.ours, _cfg(), self.env))
        self.assertIn("lacks netem", runner.preflight_skip(scenarios["loss-05-adaptive"], self.ours, _cfg(), {**self.env, "netem_available": False}))
        self.assertIn("root", runner.preflight_skip(scenarios["loss-05-adaptive"], self.ours, _cfg(), {**self.env, "is_root": False}))
        self.assertIsNone(runner.preflight_skip(scenarios["loss-05-adaptive"], self.ours, _cfg(), self.env))
        self.assertIsNone(runner.preflight_skip(scenarios["loss-05-adaptive"], self.upstream, _cfg(), self.env))

    def test_fake_tcp_requires_root_and_declared_carrier(self):
        scenario = Scenario(id="fake", suite="netem", setting="adaptive", transport="fake-tcp")
        self.assertIsNone(runner.preflight_skip(scenario, builtin_adapters()["upstream-tun"], _cfg(), self.env))
        self.assertIsNone(runner.preflight_skip(scenario, self.ours, _cfg(), self.env))
        self.assertIn("needs root", runner.preflight_skip(scenario, self.ours, _cfg(), {**self.env, "is_root": False}))
        socks = builtin_adapters()["our-socks5"]
        fake_proxy = Scenario(id="fake-proxy", suite="netem", setting="adaptive", app="socks5-tcp", transport="fake-tcp")
        self.assertIsNone(runner.preflight_skip(fake_proxy, socks, _cfg(), self.env))
        yamabiko = builtin_adapters()["upstream-yamabiko"]
        self.assertIn("does not support carrier", runner.preflight_skip(fake_proxy, yamabiko, _cfg(), self.env))
        missing_setting = Scenario(id="x", suite="netem", setting="turbo", transport="udp")
        self.assertIn("has no profile", runner.preflight_skip(missing_setting, self.upstream, _cfg(), self.env))
        removed_fixed = Scenario(id="removed", suite="netem", setting="fec", transport="udp")
        for adapter in (self.upstream, self.ours):
            reason = runner.preflight_skip(removed_fixed, adapter, _cfg(), self.env)
            self.assertIn("has no profile 'fec'", reason)
            self.assertIn("adaptive", reason)
            self.assertIn("base", reason)

    def test_tun_adapter_needs_netem_tun_device_and_root(self):
        tun = builtin_adapters()["upstream-tun"]
        scenario = make_scenarios("netem")[0]
        self.assertIn("loopback suite is direct-mode only", runner.preflight_skip(scenario, tun, _cfg(suite="loopback"), self.env))
        self.assertIn("needs /dev/net/tun", runner.preflight_skip(scenario, tun, _cfg(), {**self.env, "tun_device": False}))
        self.assertIn("needs root", runner.preflight_skip(scenario, tun, _cfg(), {**self.env, "is_root": False, "tun_device": True}))
        self.assertIsNone(runner.preflight_skip(scenario, tun, _cfg(), {**self.env, "tun_device": True}))

    def test_our_tun_needs_tun_device_and_declares_all_carriers(self):
        scenario = make_scenarios("netem")[0]
        self.assertIn("needs /dev/net/tun", runner.preflight_skip(scenario, self.ours, _cfg(), {**self.env, "tun_device": False}))
        self.assertIsNone(runner.preflight_skip(scenario, self.ours, _cfg(), self.env))
        carrier = next(s for s in make_scenarios("netem") if s.id == "carrier-udp-block-auto")
        self.assertIsNone(runner.preflight_skip(carrier, self.ours, _cfg(), self.env))
        # Raw-IP TUN still opens /dev/net/tun regardless of the carrier policy.
        self.assertIn("needs /dev/net/tun", runner.preflight_skip(carrier, self.ours, _cfg(), {**self.env, "tun_device": False}))
        for transport in ("udp", "fake-tcp", "auto"):
            candidate = Scenario(id=f"our-{transport}", suite="netem", setting="adaptive", transport=transport)
            self.assertIsNone(runner.preflight_skip(candidate, self.ours, _cfg(), self.env))
            self.assertIn("needs root", runner.preflight_skip(candidate, self.ours, _cfg(), {**self.env, "is_root": False}))
        # TUN is netem-only; loopback stays a direct-suite reference run.
        self.assertIn("netem", runner.preflight_skip(scenario, self.ours, _cfg(suite="loopback"), self.env))

    def test_application_modes_are_capability_gated(self):
        scenarios = {s.id: s for s in make_scenarios("netem")}
        tcp_scenario = scenarios["proxy-tcp-adaptive"]
        udp_scenario = scenarios["proxy-udp-adaptive"]
        tcp_adapter = builtin_adapters()["upstream-yamabiko"]
        udp_adapter = builtin_adapters()["upstream-yamabiko-udp"]
        # The raw-IP TUN pair has only the UDP echo workload and records proxy scenarios as skipped.
        for adapter in (self.ours, builtin_adapters()["upstream-tun"]):
            reason = runner.preflight_skip(tcp_scenario, adapter, _cfg(), self.env)
            self.assertIn("no workload for application mode 'socks5-tcp'", reason)
            self.assertIn("declared apps: udp-echo", reason)
        # yamabiko's proxy modes need no /dev/net/tun; the netem suite still needs root.
        proxy_env = {**self.env, "tun_device": False}
        self.assertIsNone(runner.preflight_skip(tcp_scenario, tcp_adapter, _cfg(), proxy_env))
        self.assertIsNone(runner.preflight_skip(udp_scenario, udp_adapter, _cfg(), proxy_env))
        self.assertIn("no workload for application mode 'socks5-udp'", runner.preflight_skip(udp_scenario, tcp_adapter, _cfg(), proxy_env))
        self.assertIn("no workload for application mode 'socks5-tcp'", runner.preflight_skip(tcp_scenario, udp_adapter, _cfg(), proxy_env))
        self.assertIn("no workload for application mode 'udp-echo'", runner.preflight_skip(scenarios["throughput-clean-adaptive"], tcp_adapter, _cfg(), proxy_env))
        self.assertIn("netem", runner.preflight_skip(tcp_scenario, tcp_adapter, _cfg(suite="loopback"), proxy_env))
        self.assertIn("root", runner.preflight_skip(udp_scenario, udp_adapter, _cfg(), {**proxy_env, "is_root": False}))
        # Our relay/proxy pair covers SOCKS5 TCP+UDP over udp/fake-tcp/auto;
        # it needs root netns but not /dev/net/tun.
        socks = builtin_adapters()["our-socks5"]
        for sid, scenario in scenarios.items():
            if not sid.startswith("proxy-"):
                continue
            self.assertIsNone(runner.preflight_skip(scenario, socks, _cfg(), proxy_env), sid)
            self.assertIn("root", runner.preflight_skip(scenario, socks, _cfg(), {**proxy_env, "is_root": False}), sid)
        for sid in ("proxy-tcp-faketcp-adaptive", "proxy-tcp-auto-adaptive"):
            self.assertIn("does not support carrier", runner.preflight_skip(scenarios[sid], tcp_adapter, _cfg(), proxy_env))
        for sid in ("proxy-udp-faketcp-adaptive", "proxy-udp-auto-adaptive"):
            self.assertIn("does not support carrier", runner.preflight_skip(scenarios[sid], udp_adapter, _cfg(), proxy_env))
        self.assertIn("no workload for application mode 'udp-echo'", runner.preflight_skip(scenarios["throughput-clean-adaptive"], socks, _cfg(), proxy_env))

    def test_fault_scenario_is_skipped_when_effective_duration_cannot_cover_it(self):
        recovery = next(s for s in make_scenarios("netem") if s.id == "recovery-blackout-3s-adaptive")
        at_s = recovery.fault["at_s"]
        too_short = _cfg(upstream_bin="x", duration=at_s + recovery.fault["duration_s"] + 0.1)
        reason = runner.preflight_skip(recovery, self.upstream, too_short, self.env)
        self.assertIn("fault window", reason)
        effective = runner._effective_scenario(recovery, _cfg(duration=60.0, warmup=0.3, drain=0.4))
        self.assertEqual((effective.duration_s, effective.warmup_s, effective.drain_s), (60.0, 0.3, 0.4))
        self.assertNotEqual(recovery.duration_s, 60.0)

    def test_linux_preflight_does_not_claim_netem_without_probe(self):
        info = __import__("linux_env").linux_preflight(probe_netns=False)
        self.assertIn("system", info)
        self.assertIn("tools", info)
        self.assertIn("netem_available", info)
        self.assertIsInstance(info["reasons"], list)
        if sys.platform != "linux":
            self.assertFalse(info["netem_available"])
            self.assertIn("not Linux", info["reasons"])


class SavedRunComparisonTests(unittest.TestCase):
    def _summary(self, adapter, values):
        results = [
            {
                "scenario_id": "s1", "adapter": adapter, "round": i + 1, "status": "ok", "mode": "netem",
                "setting": "adaptive", "transport": "udp",
                "metrics": {"delivered_mbps": float(values[i]), "delivery_ratio": 1.0, "tunnel_cpu_pct": 120.0},
            }
            for i in range(len(values))
        ]
        return {
            "schema": "tsubasa-parity-run/1",
            "generated_at": "2026-01-01T00:00:00Z",
            "suite": "netem",
            "options": {"rounds": len(values)},
            "environment": {},
            "adapters": [{"id": adapter, "mode": "direct"}],
            "scenario_matrix": [{"id": "s1"}],
            "results": results,
            "aggregates": aggregate_results(results),
            "comparisons": [],
        }

    def test_auto_pairs_and_compare_saved_runs(self):
        baseline = self._summary("upstream-direct", [100, 101, 102])
        candidate = self._summary("our-direct", [95, 96, 97])
        self.assertEqual(runner.auto_pairs_across_runs(baseline, candidate), [("upstream-direct", "our-direct")])
        with tempfile.TemporaryDirectory() as tmp:
            base_path = Path(tmp) / "base.json"
            cand_path = Path(tmp) / "cand.json"
            out_path = Path(tmp) / "cmp.json"
            base_path.write_text(json.dumps(baseline), encoding="utf-8")
            cand_path.write_text(json.dumps(candidate), encoding="utf-8")
            payload = runner.compare_saved_runs(base_path, cand_path, None, out_path)
            self.assertEqual(payload["schema"], "tsubasa-parity-comparison/1")
            self.assertEqual(payload["pairs"], [["upstream-direct", "our-direct"]])
            metrics = payload["comparisons"][0]["metrics"]
            self.assertEqual(metrics["delivered_mbps"]["signal"], "regression_signal")
            self.assertEqual(metrics["tunnel_cpu_pct"]["signal"], "within_variance")
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8"))["pairs"], [["upstream-direct", "our-direct"]])
            with self.assertRaises(runner.RunnerError):
                runner.compare_saved_runs(base_path, cand_path, [("nope", "our-direct")])
            other = self._summary("our-final-direct", [90, 91, 92])
            other_path = Path(tmp) / "other.json"
            other_path.write_text(json.dumps(other), encoding="utf-8")
            # A final-CLI candidate id can auto-pair with any upstream adapter of the same mode.
            self.assertEqual(runner.auto_pairs_across_runs(baseline, other), [("upstream-direct", "our-final-direct")])
            other["adapters"][0]["mode"] = "tun"
            other_path.write_text(json.dumps(other), encoding="utf-8")
            self.assertEqual(runner.auto_pairs_across_runs(baseline, other), [])
            with self.assertRaises(runner.RunnerError):
                runner.compare_saved_runs(base_path, other_path)
            broken = Path(tmp) / "broken.json"
            broken.write_text(json.dumps({"schema": "other"}), encoding="utf-8")
            with self.assertRaises(runner.RunnerError):
                runner.load_summary(broken)


if __name__ == "__main__":
    unittest.main()
