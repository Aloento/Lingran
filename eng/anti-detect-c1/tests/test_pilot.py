"""Unit/mechanics tests for the R2 2.4 routed ARM64 resource pilot (non-gate)."""
from __future__ import annotations

import copy
import json
import struct
import tempfile
import unittest
from pathlib import Path

from c1 import pilot as P
from c1.common import GATE_STATUS_NONGATE, NORMAL_PROFILES, NORMAL_RATE_CAP_VERSION, NORMAL_RATE_CAPS_MBPS


def make_manifest(run_id: str = "pilot-unit-test") -> dict:
    return {
        "schema": P.PILOT_SCHEMA, "run_id": run_id, "status": "PROPOSED_ONLY", "purpose": "unit fixture",
        "pilot_only": True, "mode": "non_gate", "gate_status": GATE_STATUS_NONGATE,
        "platform": {"os": "linux", "arch": "aarch64", "hostname": "unit"}, "governing": {}, "candidate": {},
        "upstream": {}, "evaluator": {"files": {}},
        "capture": {"snaplen": 96, "orig_len_preserved": True, "keep_audit_pcap": False},
        "topology": {"client_ip": "172.31.50.2", "server_ip": "172.31.50.1", "prefix_len": 30,
                     "target": {"port": 19001, "udp_port": 19001}},
        "pilot": {
            "kind": "resource_only_routed_arm64", "no_u1": True, "no_holdout": True,
            "never_enters_c1_dataset": True, "total_sessions": 210, "seed": 20261231,
            "normal": {"total": 150, "observation_s": 30.0, "profiles": {p: 30 for p in NORMAL_PROFILES},
                       "rate_cap_version": NORMAL_RATE_CAP_VERSION, "rate_caps_mbps": dict(NORMAL_RATE_CAPS_MBPS)},
            "tunnel": {"candidates": ["S2", "U2"], "workloads": list(P.PILOT_WORKLOADS), "sessions_per_cell": 5, "total": 60},
        },
        "projection_rule": {
            "envelope_factor": 2.0, "stored_cap_bytes": 30_000_000_000, "reserve_bytes": 25_000_000_000,
            "start_free_min_bytes": 60_000_000_000, "transfer_cap_bytes": 100_000_000_000,
            "allowance_packages_models_logs_bytes": 500_000_000, "allowance_transient_workspace_bytes": 3_000_000_000,
            "gate_target_normal_per_profile": 10_000, "gate_min_normal_per_profile": 6_000,
            "gate_target_tunnel_per_cell": 120, "gate_min_tunnel_per_cell": 60,
            "require_target_projection_pass": True,
        },
        "window_request": {"requested_start_utc": "2026-12-31T10:00:00Z", "requested_end_utc": "2026-12-31T15:00:00Z",
                           "earliest_start_utc": "2026-12-31T08:00:00Z", "latest_end_utc": "2026-12-31T16:00:00Z", "max_duration_hours": 6},
        "runtime": {"deploy_root": "/home/ubuntu/c1-pilot-unit", "out_dir": "/home/ubuntu/c1-pilot-unit/results"},
    }


def fake_sessions(normal_raw=1000, tunnel_raw=500, feature=200, normal_wire=2000, tunnel_wire=1000) -> list[dict]:
    rows = []
    idx = 0
    for p in NORMAL_PROFILES:
        for i in range(30):
            idx += 1
            rows.append({
                "gate_status": "NOT_A_GATE", "session_id": f"psid-{idx:032x}", "ok": True, "integrity_ok": True, "kind": "normal", "stratum": f"normal:{p}",
                "capture": {"wire_bytes_total": normal_wire, "tcpdump": {"packets_dropped_by_kernel": 0}, "attribution": {"bpf_attribution_ok": True}},
                "raw_shape": {"bytes": normal_raw}, "feature": {"row_bytes": feature}, "host_load": {"anomaly_detected": False},
            })
    for c in P.PILOT_CANDIDATES:
        for w in P.PILOT_WORKLOADS:
            for i in range(5):
                idx += 1
                rows.append({
                    "gate_status": "NOT_A_GATE", "session_id": f"psid-{idx:032x}", "ok": True, "integrity_ok": True, "kind": "tunnel", "stratum": f"tunnel:{c}:{w}",
                    "capture": {"wire_bytes_total": tunnel_wire, "tcpdump": {"packets_dropped_by_kernel": 0}, "attribution": {"bpf_attribution_ok": True}},
                    "raw_shape": {"bytes": tunnel_raw}, "feature": {"row_bytes": feature}, "host_load": {"anomaly_detected": False},
                })
    return rows


def make_approval(manifest_sha: str, start="2026-12-31T10:00:00Z", end="2026-12-31T15:00:00Z") -> dict:
    return {
        "schema": P.APPROVAL_SCHEMA, "decision": P.APPROVAL_DECISION, "gate_status": GATE_STATUS_NONGATE,
        "approved_manifest_sha256": manifest_sha, "granted_by": "unit-test-lead", "granted_at_utc": "2026-12-31T09:00:00Z",
        "scope": "R2 2.4 resource-only routed ARM64 pilot", "bench_lab_idle_confirmed": True, "no_gate_claim_acknowledged": True,
        "granted_window_utc": {"start": start, "end": end},
    }


def pcap_bytes(packets: list[tuple[int, bytes]]) -> bytes:
    # classic pcap little-endian, microsecond, linktype Ethernet (1)
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, (orig_len, frame) in enumerate(packets):
        out.extend(struct.pack("<IIII", 1700000000, i * 1000, len(frame), orig_len))
        out.extend(frame)
    return bytes(out)


def eth_ipv4(src, dst, proto, payload, total_len=None):
    ip_len = 20 + len(payload) if total_len is None else total_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, proto, 0, bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    eth = b"\x00" * 12 + b"\x08\x00"
    return eth + ip + payload


def tcp_seg(sport, dport, seq, flags, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 << 4), flags, 65535, 0, 0) + payload


def udp_seg(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def quic_initial(dcid: bytes = b"\x01" * 8, scid: bytes = b"") -> bytes:
    # long header, fixed, v1, Initial (type bits 00) => 0xC0
    return bytes([0xC0]) + (1).to_bytes(4, "big") + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00\x00"


class PilotTests(unittest.TestCase):
    def test_manifest_validation_and_counts(self):
        man = make_manifest()
        self.assertIs(P.validate_manifest(man), man)
        rows = P.planned_sessions(man)
        self.assertEqual(len(rows), 210)
        counts = P._counts_from_plan(rows)
        self.assertEqual(len(counts), 17)
        for p in NORMAL_PROFILES:
            self.assertEqual(counts[f"normal:{p}"], 30)
        for c in P.PILOT_CANDIDATES:
            for w in P.PILOT_WORKLOADS:
                self.assertEqual(counts[f"tunnel:{c}:{w}"], 5)
        self.assertEqual(rows[0]["kind"], "normal")
        self.assertEqual(rows[149]["profile"], "api")
        self.assertEqual(rows[150]["candidate"], "S2"); self.assertEqual(rows[150]["workload"], "W1")
        self.assertEqual(rows[-1]["candidate"], "U2"); self.assertEqual(rows[-1]["workload"], "W6")
        bad = copy.deepcopy(man); bad["pilot"]["tunnel"]["sessions_per_cell"] = 6
        with self.assertRaises(P.C1Error):
            P.validate_manifest(bad)
        bad = copy.deepcopy(man); bad["mode"] = "gate_candidate"
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        bad = copy.deepcopy(man); bad["pilot"]["normal"]["profiles"]["web"] = 29
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        bad = copy.deepcopy(man); bad["runtime"]["out_dir"] = "/tmp/pilot/results"
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        bad = copy.deepcopy(man); bad["runtime"]["out_dir"] = "/home/ubuntu/wrong/results"
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        bad = copy.deepcopy(man); bad["pilot"]["extra"] = "U1"
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)

    def test_approval_matches_frozen_manifest_and_window(self):
        man = make_manifest()
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "m.json"; mp.write_text(json.dumps(man), encoding="utf-8")
            import hashlib
            sha = hashlib.sha256(mp.read_bytes()).hexdigest()
            ap = make_approval(sha)
            now = P._utc_parse("2026-12-31T11:00:00Z", "test")
            P.validate_approval(man, sha, ap, now)
            for field, value in (("approved_manifest_sha256", "0" * 64), ("bench_lab_idle_confirmed", False), ("decision", "approved")):
                bad = copy.deepcopy(ap); bad[field] = value
                with self.assertRaises(P.C1Error): P.validate_approval(man, sha, bad, now)
            with self.assertRaises(P.C1Error):
                P.validate_approval(man, sha, ap, P._utc_parse("2026-12-31T16:00:00Z", "test"))
            bad = copy.deepcopy(ap); bad["granted_window_utc"] = {"start": "2026-12-31T10:00:00Z", "end": "2026-12-31T17:00:00Z"}
            with self.assertRaises(P.C1Error): P.validate_approval(man, sha, bad, now)

    def test_plan_writes_plan_only_not_gate(self):
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "manifest.json"; man = make_manifest(); mp.write_text(json.dumps(man), encoding="utf-8")
            out = Path(td) / "plan"
            plan = P.plan_pilot(mp, out)
            self.assertEqual(plan["gate_status"], "NOT_A_GATE")
            self.assertEqual(plan["total_sessions"], 210)
            self.assertIn("PLAN_ONLY_NOT_RUN", plan["status"])
            self.assertTrue((out / "PILOT-PLAN.json").exists())
            with self.assertRaises(P.C1Error): P.plan_pilot(mp, out)

    def test_envelope_math_zero_sigma_and_undefined(self):
        e = P._envelope([10, 20, 30])
        self.assertAlmostEqual(e["mean"], 20); self.assertAlmostEqual(e["stdev"], 10); self.assertAlmostEqual(e["u_envelope"], 100.0)
        e0 = P._envelope([5, 5, 5])
        self.assertEqual(e0["stdev"], 0); self.assertEqual(e0["u_envelope"], 10.0); self.assertTrue(e0["sigma_zero_or_undefined"])
        e1 = P._envelope([7])
        self.assertIsNone(e1["stdev"]); self.assertEqual(e1["u_envelope"], 14.0)

    def test_projection_pass_and_fail_closed(self):
        man = make_manifest(); sessions = fake_sessions()
        free_before = 74_652_147_712; free_after = 74_652_147_712
        pr = P.compute_projection(sessions, man, free_before, free_after)
        self.assertEqual(pr["status"], "PASS_RESOURCE_PROJECTION_FIT")
        self.assertTrue(pr["all_checks_pass"])
        self.assertEqual(pr["gate_status"], "NOT_A_GATE")
        t = pr["target_projection"]
        self.assertEqual(t["counts"]["normal_total"], 50_000); self.assertEqual(t["counts"]["tunnel_total"], 1_440)
        # raw normal U=2000 * 50000 = 100,000,000; tunnel U=1000 * 1440 = 1,440,000; feature global U=400 * 51440 = 20,576,000; + 3.5e9 allowances
        self.assertAlmostEqual(t["projected_raw_shape_bytes"], 101_440_000)
        self.assertAlmostEqual(t["projected_feature_bytes"], 20_576_000)
        self.assertAlmostEqual(t["projected_stored_bytes"], t["projected_raw_shape_bytes"] + t["projected_feature_bytes"] + 3_500_000_000)
        self.assertAlmostEqual(t["projected_transfer_bytes"], 5 * 10_000 * 4_000 + 12 * 120 * 2_000)
        # drop -> invalid pilot, never PASS
        bad = copy.deepcopy(sessions); bad[10]["capture"]["tcpdump"]["packets_dropped_by_kernel"] = 1
        pr2 = P.compute_projection(bad, man, free_before, free_after)
        self.assertEqual(pr2["status"], "BLOCKED_PILOT_INVALID"); self.assertFalse(pr2["checks"]["capture_drops_zero"])
        # huge raw -> resource projection blocked (not invalid)
        huge = fake_sessions(normal_raw=1_000_000_000, tunnel_raw=1_000_000_000)
        pr3 = P.compute_projection(huge, man, free_before, free_after)
        self.assertEqual(pr3["status"], "BLOCKED_RESOURCE_PROJECTION"); self.assertFalse(pr3["checks"]["projected_stored_target_le_30GB"])
        # low free root -> resource blocked
        pr4 = P.compute_projection(sessions, man, 50_000_000_000, 50_000_000_000)
        self.assertEqual(pr4["status"], "BLOCKED_RESOURCE_PROJECTION"); self.assertFalse(pr4["checks"]["start_free_at_least_60GB"])
        # host anomaly -> resource blocked
        an = copy.deepcopy(sessions); an[0]["host_load"]["anomaly_detected"] = True
        pr5 = P.compute_projection(an, man, free_before, free_after)
        self.assertEqual(pr5["status"], "BLOCKED_RESOURCE_PROJECTION"); self.assertFalse(pr5["checks"]["host_load_clean"])

    def test_analyze_pcap_tcp_and_quic_fields(self):
        c, s = "172.31.50.2", "172.31.50.1"
        cp, sp = 40000, 19001
        t_syn = eth_ipv4(c, s, 6, tcp_seg(cp, sp, 100, 0x02))
        t_synack = eth_ipv4(s, c, 6, tcp_seg(sp, cp, 500, 0x12))
        t_ack = eth_ipv4(c, s, 6, tcp_seg(cp, sp, 101, 0x10))
        t_data = eth_ipv4(c, s, 6, tcp_seg(cp, sp, 101, 0x18, b"hello"))
        t_retrans = eth_ipv4(s, c, 6, tcp_seg(cp, sp, 101, 0x18, b"hello"))  # wrong direction seq; separate key -> not counted
        t_retrans2 = eth_ipv4(c, s, 6, tcp_seg(cp, sp, 101, 0x18, b"hello"))  # exact duplicate same dir -> counted
        t_fin = eth_ipv4(c, s, 6, tcp_seg(cp, sp, 106, 0x11))
        q1 = eth_ipv4(c, s, 17, udp_seg(51000, 24443, quic_initial(b"\xaa" * 8)))
        q2 = eth_ipv4(c, s, 17, udp_seg(51000, 24443, quic_initial(b"\xaa" * 8)))
        data = pcap_bytes([(len(f), f) for f in (t_syn, t_synack, t_ack, t_data, t_retrans, t_retrans2, t_fin, q1, q2)])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.pcap"; p.write_bytes(data)
            a = P.analyze_pcap_file(p, c, s)
        self.assertEqual(a["packets_total"], 9); self.assertEqual(a["packets_matched"], 9); self.assertEqual(a["packets_skipped"], 0)
        self.assertEqual(a["wire_packets_c2s"], 7); self.assertEqual(a["wire_packets_s2c"], 2)
        self.assertEqual(a["tcp"]["syn_packets"], 1); self.assertEqual(a["tcp"]["syn_ack_packets"], 1)
        self.assertEqual(a["tcp"]["handshake_packets"], 2); self.assertEqual(a["tcp"]["teardown_packets"], 1)
        self.assertEqual(a["tcp"]["retransmitted_data_or_synfin_packets"], 1)
        self.assertEqual(a["tcp"]["unique_tcp_flows"], 1)
        self.assertEqual(a["udp"]["datagrams"], 2); self.assertEqual(a["udp"]["quic_initial_packets"], 2)
        self.assertEqual(a["udp"]["quic_initial_repeat_packets"], 1)

    def test_tcpdump_summary_parser_and_quic_header(self):
        s = P.parse_tcpdump_summary("tcpdump: listening on c1ps, link-type EN10MB (Ethernet), snapshot length 96 bytes\n12 packets captured\n12 packets received by filter\n0 packets dropped by kernel\n")
        self.assertEqual(s, {"packets_captured": 12, "packets_received_by_filter": 12, "packets_dropped_by_kernel": 0})
        info = P._quic_long_header_info(quic_initial(b"\x01" * 8, b"\x02" * 4))
        self.assertEqual(info["kind"], "initial"); self.assertEqual(info["dcid"], "01" * 8); self.assertEqual(info["scid"], "02" * 4)
        self.assertIsNone(P._quic_long_header_info(b"\x00" * 10))

    def test_u2_config_has_look_quic_and_no_secret(self):
        man = make_manifest()
        class Topo: server_ip = "172.31.50.1"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            ctx = P._phase_configs(man, "u2", out, Topo(), 21080, 24443)
            txt = (out / "configs" / "u2-yamabiko.toml").read_text(encoding="utf-8")
            self.assertIn('look = "quic"', txt); self.assertIn('look-name = "a.site.example"', txt)
            self.assertIn('socks-listen = "127.0.0.1:21080"', txt); self.assertIn("[obfs]\nenabled = false", txt)
            self.assertNotIn("password", txt.lower())
            self.assertEqual(ctx["tunnel_target_host"], "10.252.0.1"); self.assertEqual(ctx["password_env_name"], "TSUBASA_PASSWORD")


if __name__ == "__main__":
    unittest.main()
