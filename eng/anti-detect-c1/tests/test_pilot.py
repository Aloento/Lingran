"""Unit/mechanics tests for the R2 2.4 routed ARM64 resource pilot (non-gate)."""
from __future__ import annotations

import copy
import json
import os
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from c1 import pilot as P
from c1.common import GATE_STATUS_NONGATE, NORMAL_PROFILES, NORMAL_RATE_CAP_VERSION, NORMAL_RATE_CAPS_MBPS


def make_manifest(run_id: str = "pilot-unit-test") -> dict:
    return {
        "schema": P.PILOT_SCHEMA, "run_id": run_id, "status": "PROPOSED_ONLY", "purpose": "unit fixture",
        "pilot_only": True, "mode": "non_gate", "gate_status": GATE_STATUS_NONGATE,
        "platform": {"os": "linux", "arch": "aarch64", "hostname": "unit", "cpu_count": 4}, "governing": {}, "candidate": {},
        "upstream": {}, "evaluator": {"files": {}},
        "capture": {"snaplen": 96, "orig_len_preserved": True, "keep_audit_pcap": False,
                    "bpf_filter": "ip and host 10.250.0.2 and host 10.250.0.1",
                    "bpf_filter_values": {"client_ip": "10.250.0.2", "server_ip": "10.250.0.1"},
                    "post_worker_drain_s": 0.5},
        "topology": {"client_ip": "10.250.0.2", "server_ip": "10.250.0.1", "prefix_len": 30,
                     "target": {"tcp_port": 19001, "udp_port": 19001}},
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
        "runtime": {"deploy_root": "/home/ubuntu/c1-pilot-unit", "out_dir": "/home/ubuntu/c1-pilot-unit/results",
                    "host_load_policy": P.host_load_limits(4)},
        "approval_request": {
            "schema": P.APPROVAL_SCHEMA, "decision": P.APPROVAL_DECISION, "gate_status": GATE_STATUS_NONGATE,
            "scope": "R2 section 2.4 measured routed ARM64 resource-only pilot (non-holdout, non-gate)",
        },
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
        "scope": "R2 section 2.4 measured routed ARM64 resource-only pilot (non-holdout, non-gate)", "bench_lab_idle_confirmed": True, "no_gate_claim_acknowledged": True,
        "cross_published_s2_provenance_accepted": True,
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


def arp_frame(sender_ip, target_ip, op=1, sender_mac=b"\x02" * 6):
    eth = b"\xff" * 6 + sender_mac + b"\x08\x06"
    ip = lambda x: bytes(map(int, x.split(".")))
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sender_mac + ip(sender_ip) + b"\x00" * 6 + ip(target_ip)
    return eth + arp


def tcp_seg(sport, dport, seq, flags, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 << 4), flags, 65535, 0, 0) + payload


def udp_seg(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def quic_initial(dcid: bytes = b"\x01" * 8, scid: bytes = b"") -> bytes:
    # long header, fixed, v1, Initial (type bits 00) => 0xC0
    return bytes([0xC0]) + (1).to_bytes(4, "big") + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00\x00"


def fake_host_snapshot(cpu_total=1000, cpu_idle=800, load1=0.2, mem_avail=10_000_000_000,
                       root_free=70_000_000_000, psi_cpu=0.0, psi_io=0.0, psi_mem=0.0,
                       bench_lab=None, swap_total=0, swap_free=0, time_utc="2026-12-31T10:00:00Z") -> dict:
    psi = {}
    for resource, val in (("cpu", psi_cpu), ("io", psi_io), ("memory", psi_mem)):
        psi[resource] = {"available": True, "some": {"avg10": float(val), "avg60": 0.0}}
    psi["available"] = True
    return {
        "label": "synthetic", "time_utc": time_utc, "loadavg": [load1, 0.0, 0.0], "ncpu": 4,
        "cpu": {"total": cpu_total, "idle": cpu_idle, "busy": cpu_total - cpu_idle},
        "psi": psi, "mem_available_bytes": mem_avail, "swap_total_bytes": swap_total, "swap_free_bytes": swap_free,
        "root_disk": {"free_bytes": root_free},
        "processes": {"bench_lab_candidates": bench_lab or []},
        "netdev": {"lo": {"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0},
                   "eth0": {"rx_bytes": 100, "tx_bytes": 50, "rx_packets": 1, "tx_packets": 1}},
        "diskstats": {"bytes_read": 0, "bytes_written": 0},
    }


class _DoneThread:
    def join(self, timeout=None):
        return None


class _StuckThread(_DoneThread):
    def is_alive(self):
        return True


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
        bad = copy.deepcopy(man); bad["runtime"]["host_load_policy"]["during"]["cpu_busy_percent_max"] = 95.0
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        self.assertNotIn("port", man["topology"]["target"])
        self.assertEqual(P.target_tcp_port(man), 19001)
        self.assertEqual(P.pilot_bpf_filter("10.250.0.2", "10.250.0.1"), "ip and host 10.250.0.2 and host 10.250.0.1")
        self.assertEqual(P.PILOT_CAPTURE_DRAIN_S, 0.5)
        for old, new in (("bpf_filter", "host 10.250.0.2 and host 10.250.0.1"),
                         ("bpf_filter_values", {"client_ip": "10.250.0.2", "server_ip": "10.250.0.9"}),
                         ("post_worker_drain_s", 0.0), ("post_worker_drain_s", 0.5)):
            bad = copy.deepcopy(man); bad["capture"][old] = new
            if old == "post_worker_drain_s" and new == 0.5:
                del bad["capture"][old]
            with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        bad = copy.deepcopy(man); bad["topology"]["target"] = {"port": 19001, "udp_port": 19001}
        with self.assertRaises(P.C1Error): P.validate_manifest(bad)
        with self.assertRaises(P.C1Error): P.target_tcp_port(bad)
        bad = copy.deepcopy(man); bad["topology"]["target"]["tcp_port"] = "19001"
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
            for field, value in (("approved_manifest_sha256", "0" * 64), ("bench_lab_idle_confirmed", False), ("decision", "approved"), ("cross_published_s2_provenance_accepted", False)):
                bad = copy.deepcopy(ap); bad[field] = value
                with self.assertRaises(P.C1Error): P.validate_approval(man, sha, bad, now)
            with self.assertRaises(P.C1Error):
                P.validate_approval(man, sha, ap, P._utc_parse("2026-12-31T16:00:00Z", "test"))
            bad = copy.deepcopy(ap); bad["granted_window_utc"] = {"start": "2026-12-31T10:00:00Z", "end": "2026-12-31T17:00:00Z"}
            with self.assertRaises(P.C1Error): P.validate_approval(man, sha, bad, now)
            for field, value in (("granted_at_utc", "2026-12-31T12:00:00Z"), ("granted_at_utc", "not-a-timestamp"), ("scope", "a shorter scope")):
                bad = copy.deepcopy(ap); bad[field] = value
                with self.assertRaises(P.C1Error): P.validate_approval(man, sha, bad, now)

    def test_approval_default_now_and_production_run_pilot_call_path(self):
        import datetime as _dt
        import hashlib
        now = P._now_dt()
        def fmt(dt): return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        man = make_manifest()
        man["window_request"].update({
            "requested_start_utc": fmt(now), "requested_end_utc": fmt(now + _dt.timedelta(hours=5)),
            "earliest_start_utc": fmt(now - _dt.timedelta(hours=1)), "latest_end_utc": fmt(now + _dt.timedelta(hours=6)),
        })
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mp = root / "manifest.json"; mp.write_text(json.dumps(man), encoding="utf-8")
            sha = hashlib.sha256(mp.read_bytes()).hexdigest()
            approval = make_approval(sha, start=fmt(now - _dt.timedelta(minutes=5)), end=fmt(now + _dt.timedelta(minutes=5)))
            approval["granted_at_utc"] = fmt(now - _dt.timedelta(minutes=10))
            # Regression: omit now exactly as production run_pilot does; granted_at comparison must not hit None.
            checked = P.validate_approval(man, sha, approval)
            self.assertLessEqual(checked["window_start"], checked["now"])
            self.assertLess(checked["now"], checked["window_end"])
            ap = root / "approval.json"; ap.write_text(json.dumps(approval), encoding="utf-8")
            # Real production entry: validate_approval is reached before evaluator file verification and output creation.
            with self.assertRaises(P.C1Error) as cm:
                P.run_pilot(mp, ap)
            self.assertIn("evaluator.files", str(cm.exception))
            self.assertFalse((root / "results").exists())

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
        c, s = "10.250.0.2", "10.250.0.1"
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

    def test_arp_and_mismatched_ip_are_fail_closed_attribution(self):
        c, s = "10.250.0.2", "10.250.0.1"
        u1 = eth_ipv4(c, s, 17, udp_seg(51000, 19001, b"a" * 30))
        u2 = eth_ipv4(s, c, 17, udp_seg(19001, 51000, b"b" * 30))
        arp_req = arp_frame(c, s, op=1)
        arp_rep = arp_frame(s, c, op=2)
        other = eth_ipv4("10.250.0.9", s, 6, tcp_seg(40000, 19001, 1, 0x02))
        frames = [u1, u2, arp_req, arp_rep, other]
        data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 96, 1))
        for i, f in enumerate(frames):
            incl = f[:96]
            data += struct.pack("<IIII", 1700000000, i * 1000, len(incl), len(f)) + incl
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "arp-mixed.pcap"; p.write_bytes(bytes(data))
            shp = P.shape_records_from_pcap_file(p, "sid", c, s, snaplen_expected=96)
            a = P.analyze_pcap_file(p, c, s)
        st = shp["stats"]
        self.assertEqual(st["packets_total"], 5); self.assertEqual(st["packets_matched"], 2)
        self.assertEqual(st["packets_skipped"], 3); self.assertEqual(st["non_ip_packets"], 2)
        self.assertEqual(st["ip_mismatched_packets"], 1)
        self.assertFalse(P.pcap_attribution_ok(st))
        self.assertEqual(len(shp["records"]), 2)
        self.assertEqual(a["packets_total"], 5); self.assertEqual(a["packets_matched"], 2)
        self.assertEqual(a["packets_skipped"], 3); self.assertEqual(a["non_ip_packets"], 2)
        self.assertEqual(a["ip_mismatched_packets"], 1)
        # Clean shape stats only pass when nothing was skipped; explicit non-IP/mismatch counters must stay zero.
        self.assertTrue(P.pcap_attribution_ok({"packets_matched": 2, "packets_skipped": 0, "non_ip_packets": 0, "ip_mismatched_packets": 0}))
        self.assertFalse(P.pcap_attribution_ok({"packets_matched": 2, "packets_skipped": 0, "non_ip_packets": 1, "ip_mismatched_packets": 0}))
        self.assertFalse(P.pcap_attribution_ok({"packets_matched": 2, "packets_skipped": 0, "non_ip_packets": 0, "ip_mismatched_packets": 1}))
        self.assertFalse(P.pcap_attribution_ok({"packets_matched": 0, "packets_skipped": 0, "non_ip_packets": 0, "ip_mismatched_packets": 0}))

    def test_u2_config_has_look_quic_and_no_secret(self):
        man = make_manifest()
        class Topo: server_ip = "10.250.0.1"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            ctx = P._phase_configs(man, "u2", out, Topo(), 21080, 24443)
            txt = (out / "configs" / "u2-yamabiko.toml").read_text(encoding="utf-8")
            self.assertIn('look = "quic"', txt); self.assertIn('look-name = "a.site.example"', txt)
            self.assertIn('socks-listen = "127.0.0.1:21080"', txt); self.assertIn("[obfs]\nenabled = false", txt)
            self.assertNotIn("password", txt.lower())
            self.assertEqual(ctx["tunnel_target_host"], "10.252.0.1"); self.assertEqual(ctx["password_env_name"], "TSUBASA_PASSWORD")

    def test_s2_config_uses_manifest_tcp_port_not_legacy_port_key(self):
        man = make_manifest()
        self.assertNotIn("port", man["topology"]["target"])
        class Topo: server_ip = "10.250.0.1"
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
                P, "_make_pki", return_value={"cert_pem": "/x/cert.pem", "key_pem": "/x/key.pem", "root_pem": "/x/root.pem"}):
            P._phase_configs(man, "s2", Path(td), Topo(), 21080, 24443)
            sc = json.loads((Path(td) / "configs" / "s2-server.json").read_text(encoding="utf-8"))
            cc = json.loads((Path(td) / "configs" / "s2-client.json").read_text(encoding="utf-8"))
        self.assertEqual(sc["quicStream"]["allow"][0]["ports"], [19001])
        self.assertEqual(cc["policy"]["rules"][0]["match"]["destinationPorts"], [19001])

    def test_host_load_thresholds_and_baseline_fail_closed(self):
        limits = P.host_load_limits(4)
        self.assertEqual(limits["during"]["cpu_busy_percent_max"], 85.0)
        self.assertEqual(limits["during"]["loadavg1_max"], 3.0)
        self.assertEqual(limits["baseline"]["loadavg1_max"], 2.0)
        self.assertEqual(limits["during"]["psi_some_avg10_max"], {"cpu": 10.0, "io": 20.0, "memory": 10.0})
        clean = fake_host_snapshot()
        self.assertEqual(P.evaluate_host_load_baseline(clean, 4)["anomalies"], [])
        high = fake_host_snapshot(load1=2.5, psi_cpu=6.0)
        kinds = {a["kind"] for a in P.evaluate_host_load_baseline(high, 4)["anomalies"]}
        self.assertIn("baseline_loadavg_high", kinds); self.assertIn("baseline_psi_some_avg10_high", kinds)
        unavailable = fake_host_snapshot(); unavailable["psi"]["available"] = False
        self.assertIn("psi_unavailable", {a["kind"] for a in P.evaluate_host_load_baseline(unavailable, 4)["anomalies"]})

    def test_low_spec_profile_thresholds_are_explicit_and_fail_closed(self):
        standard = P.host_load_limits(4)
        self.assertEqual(standard["mem_available_min_bytes"], 4 * 1024 ** 3)
        self.assertEqual(standard["root_free_min_bytes"], 25_000_000_000)
        low = P.host_load_limits(4, "low-spec")
        self.assertEqual(low["mem_available_min_bytes"], 1 * 1024 ** 3)
        self.assertEqual(low["root_free_min_bytes"], 8 * 1024 ** 3)
        self.assertEqual(low["baseline"], standard["baseline"])
        self.assertEqual(low["during"], standard["during"])
        self.assertEqual(low["ncpu"], 4)
        self.assertEqual(P.host_load_limits(2, "low-spec")["during"]["loadavg1_max"], 2.0)
        with self.assertRaises(P.C1Error):
            P.host_load_limits(4, "tiny")
        small = fake_host_snapshot(mem_avail=1_100_000_000, root_free=9_000_000_000)
        self.assertEqual(P.evaluate_host_load_baseline(small, 4, profile="low-spec")["anomalies"], [])
        std_kinds = {a["kind"] for a in P.evaluate_host_load_baseline(small, 4)["anomalies"]}
        self.assertIn("low_mem_available", std_kinds)
        self.assertIn("root_free_below_reserve", std_kinds)
        too_small = fake_host_snapshot(mem_avail=1 * 1024 ** 3 - 1, root_free=8 * 1024 ** 3 - 1)
        low_kinds = {a["kind"] for a in P.evaluate_host_load_baseline(too_small, 4, profile="low-spec")["anomalies"]}
        self.assertIn("low_mem_available", low_kinds)
        self.assertIn("root_free_below_reserve", low_kinds)
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800, mem_avail=1_100_000_000, root_free=9_000_000_000)
        during = fake_host_snapshot(cpu_total=1500, cpu_idle=1250, mem_avail=1_100_000_000, root_free=9_000_000_000)
        after = fake_host_snapshot(cpu_total=2000, cpu_idle=1700, mem_avail=1_100_000_000, root_free=9_000_000_000)
        self.assertEqual(P.evaluate_host_load_phase(before, [during], after, 4, profile="low-spec")["anomalies"], [])
        self.assertIn("low_mem_available", {a["kind"] for a in P.evaluate_host_load_phase(before, [during], after, 4)["anomalies"]})
        # ci-small is a separate statistical profile but shares the explicit low-resource host floors.
        ci = P.host_load_limits(4, "ci-small")
        self.assertEqual(ci["mem_available_min_bytes"], low["mem_available_min_bytes"])
        self.assertEqual(ci["root_free_min_bytes"], low["root_free_min_bytes"])
        self.assertEqual(ci["baseline"], standard["baseline"])
        self.assertEqual(ci["during"], standard["during"])
        self.assertEqual(P.host_load_limits(2, "ci-small")["during"]["loadavg1_max"], 2.0)
        self.assertEqual(P.evaluate_host_load_baseline(small, 4, profile="ci-small")["anomalies"], [])
        ci_kinds = {a["kind"] for a in P.evaluate_host_load_baseline(too_small, 4, profile="ci-small")["anomalies"]}
        self.assertIn("low_mem_available", ci_kinds)
        self.assertIn("root_free_below_reserve", ci_kinds)
        self.assertEqual(P.evaluate_host_load_phase(before, [during], after, 4, profile="ci-small")["anomalies"], [])

    def test_host_load_phase_clean_and_anomalies_including_after(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        s1 = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        s2 = fake_host_snapshot(cpu_total=2000, cpu_idle=1700)
        after = fake_host_snapshot(cpu_total=2500, cpu_idle=2150)
        ev = P.evaluate_host_load_phase(before, [s1, s2], after, 4)
        self.assertEqual(ev["anomalies"], [])
        self.assertAlmostEqual(ev["cpu_util_percent_before_to_after"], 10.0)
        busy = fake_host_snapshot(cpu_total=1500, cpu_idle=820)
        ev2 = P.evaluate_host_load_phase(before, [busy, s2], after, 4)
        self.assertIn("cpu_busy_high", {a["kind"] for a in ev2["anomalies"]})
        bad_after = fake_host_snapshot(cpu_total=2500, cpu_idle=2150, mem_avail=1_000_000_000,
                                       load1=3.5, psi_io=25.0, bench_lab=[{"pid": 99, "comm": "bench-lab"}])
        ev3 = P.evaluate_host_load_phase(before, [s1, s2], bad_after, 4)
        after_kinds = {a["kind"] for a in ev3["anomalies"] if a["sample"] == "after"}
        self.assertIn("low_mem_available", after_kinds); self.assertIn("loadavg_high", after_kinds)
        self.assertIn("psi_some_avg10_high", after_kinds); self.assertIn("bench_lab_process_detected", after_kinds)
        high_cpu_after = fake_host_snapshot(cpu_total=1500, cpu_idle=820)
        ev4 = P.evaluate_host_load_phase(before, [], high_cpu_after, 4)
        self.assertIn("cpu_busy_high_before_to_after", {a["kind"] for a in ev4["anomalies"]})
        stalled = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        ev5 = P.evaluate_host_load_phase(before, [], stalled, 4)
        self.assertIn("cpu_counter_stalled", {a["kind"] for a in ev5["anomalies"]})

    def test_finish_load_includes_after_snapshot_anomaly(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        during = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        after = fake_host_snapshot(cpu_total=2000, cpu_idle=1700, bench_lab=[{"pid": 99, "comm": "bench-lab"}])
        state = {"before": before, "snapshots": [during], "anomalies": [], "lock": threading.Lock(),
                 "stop": threading.Event(), "thread": _DoneThread(), "ncpu": 4}
        with tempfile.TemporaryDirectory() as td, mock.patch.object(P, "host_snapshot", return_value=after):
            summary = P._finish_load(state, Path(td) / "load", "normal")
        self.assertTrue(summary["anomaly_detected"])
        self.assertTrue(any(a["sample"] == "after" and a["kind"] == "bench_lab_process_detected" for a in summary["anomalies"]))
        self.assertAlmostEqual(summary["cpu_util_percent_before_to_after"], 10.0)
        self.assertEqual(summary["host_load_limits"]["during"]["cpu_busy_percent_max"], 85.0)

    def test_finish_load_includes_monitor_sample_errors_and_stuck_thread(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        during = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        after = fake_host_snapshot(cpu_total=2000, cpu_idle=1700)
        state = {"before": before, "snapshots": [during], "anomalies": [],
                 "sample_errors": [{"time_utc": "2026-12-31T10:00:05Z", "error": "OSError: /proc unavailable"}],
                 "lock": threading.Lock(), "stop": threading.Event(), "thread": _StuckThread(), "ncpu": 4}
        with tempfile.TemporaryDirectory() as td, mock.patch.object(P, "host_snapshot", return_value=after):
            summary = P._finish_load(state, Path(td) / "load", "normal")
        kinds = {a["kind"] for a in summary["anomalies"]}
        self.assertIn("host_snapshot_failed", kinds)
        self.assertIn("load_monitor_thread_stuck", kinds)
        self.assertTrue(summary["anomaly_detected"])
        self.assertEqual(len(summary["sample_errors"]), 1)

    def test_load_monitor_records_snapshot_exception_fail_closed(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        after = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        def snapshot(label):
            if label.startswith("before"):
                return before
            if label.startswith("during"):
                raise OSError("/proc unavailable")
            return after
        stop = threading.Event()
        with tempfile.TemporaryDirectory() as td, mock.patch.object(P, "host_snapshot", side_effect=snapshot):
            state = P._load_monitor(Path(td) / "load", "normal", stop, sample_interval_s=0.05)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not state["anomalies"]:
                time.sleep(0.01)
            self.assertTrue(any(a["kind"] == "host_snapshot_failed" for a in state["anomalies"]))
            summary = P._finish_load(state, Path(td) / "load", "normal")
        self.assertTrue(summary["anomaly_detected"])
        self.assertTrue(any(a["kind"] == "host_snapshot_failed" for a in summary["anomalies"]))
        self.assertTrue(summary["sample_errors"])

    def test_finish_load_after_snapshot_exception_fail_closed(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        during = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        state = {"before": before, "snapshots": [during], "anomalies": [], "lock": threading.Lock(),
                 "stop": threading.Event(), "thread": _DoneThread(), "ncpu": 4}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(P, "host_snapshot", side_effect=OSError("/proc unavailable after")):
                summary = P._finish_load(state, Path(td) / "load", "normal")
            after_doc = json.loads((Path(td) / "load" / "after-normal.json").read_text(encoding="utf-8"))
        self.assertTrue(summary["anomaly_detected"])
        err = [a for a in summary["anomalies"] if a.get("sample") == "after" and a.get("kind") == "host_snapshot_failed"]
        self.assertEqual(len(err), 1)
        self.assertIn("/proc unavailable after", err[0]["value"]["error"])
        self.assertIn("error", after_doc)
        self.assertIn("/proc unavailable after", after_doc["error"]["error"])

    def test_load_monitor_transient_error_then_success_keeps_structured_anomaly(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        s1 = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        after = fake_host_snapshot(cpu_total=2000, cpu_idle=1700)
        calls = {"during": 0}
        lock = threading.Lock()
        success = threading.Event()
        def snapshot(label):
            if label.startswith("before"):
                return before
            if label.startswith("during"):
                with lock:
                    n = calls["during"]; calls["during"] += 1
                if n == 0:
                    raise OSError("transient /proc failure")
                success.set()
                return s1
            return after
        with tempfile.TemporaryDirectory() as td, mock.patch.object(P, "host_snapshot", side_effect=snapshot):
            state = P._load_monitor(Path(td) / "load", "normal", threading.Event(), sample_interval_s=0.02)
            self.assertTrue(success.wait(3.0), "monitor never retried after transient failure")
            deadline = time.monotonic() + 3.0
            raw = []
            while time.monotonic() < deadline:
                with state["lock"]:
                    if state["snapshots"] and any(a.get("kind") == "host_snapshot_failed" for a in state["anomalies"]):
                        raw = copy.deepcopy(state["anomalies"])
                        break
                time.sleep(0.01)
            summary = P._finish_load(state, Path(td) / "load", "normal")
        self.assertTrue(raw, "successful sample lost the earlier transient monitor anomaly")
        self.assertIn("host_snapshot_failed", {a.get("kind") for a in raw})
        self.assertTrue(all("kind" in a for a in raw))
        err = [a for a in raw if a.get("kind") == "host_snapshot_failed"][0]
        self.assertIn("transient /proc failure", err["value"]["error"])
        self.assertTrue(summary["anomaly_detected"])
        self.assertTrue(any(a.get("kind") == "host_snapshot_failed" for a in summary["anomalies"]))

    def test_load_monitor_evaluator_exception_fail_closed(self):
        before = fake_host_snapshot(cpu_total=1000, cpu_idle=800)
        during = fake_host_snapshot(cpu_total=1500, cpu_idle=1250)
        after = fake_host_snapshot(cpu_total=2000, cpu_idle=1700)
        def snapshot(label):
            if label.startswith("before"):
                return before
            if label.startswith("during"):
                return during
            return after
        real_eval = P.evaluate_host_load_phase
        eval_calls = {"n": 0}
        eval_lock = threading.Lock()
        def evaluate(*args, **kwargs):
            with eval_lock:
                n = eval_calls["n"]; eval_calls["n"] += 1
            if n == 0:
                raise RuntimeError("evaluator boom")
            return real_eval(*args, **kwargs)
        with tempfile.TemporaryDirectory() as td, mock.patch.object(P, "host_snapshot", side_effect=snapshot), \
                mock.patch.object(P, "evaluate_host_load_phase", side_effect=evaluate):
            state = P._load_monitor(Path(td) / "load", "normal", threading.Event(), sample_interval_s=0.02)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                with state["lock"]:
                    if state["sample_errors"]:
                        break
                time.sleep(0.01)
            summary = P._finish_load(state, Path(td) / "load", "normal")
        self.assertTrue(summary["anomaly_detected"])
        err = [a for a in summary["anomalies"] if a.get("kind") == "host_snapshot_failed" and a.get("sample") == "during"]
        self.assertTrue(err, "evaluator exception was not recorded fail-closed")
        self.assertIn("RuntimeError: evaluator boom", err[0]["value"]["error"])
        self.assertTrue(summary["sample_errors"])

    def test_preflight_ncpu_matches_requires_exact_integer(self):
        man = make_manifest()
        snap = fake_host_snapshot()
        self.assertTrue(P.preflight_ncpu_matches(man, snap))
        snap["ncpu"] = 8
        self.assertFalse(P.preflight_ncpu_matches(man, snap))
        snap["ncpu"] = 4.0
        self.assertFalse(P.preflight_ncpu_matches(man, snap))
        del snap["ncpu"]
        self.assertFalse(P.preflight_ncpu_matches(man, snap))
        bad = copy.deepcopy(man); bad["platform"]["cpu_count"] = True
        bad_snap = fake_host_snapshot(); bad_snap["ncpu"] = 1
        self.assertFalse(P.preflight_ncpu_matches(bad, bad_snap))
    @unittest.skipUnless(os.name == "posix", "POSIX file mode bits required")
    def test_verify_binary_entries_exec_only_entrypoints(self):
        man = make_manifest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def entry(rel: str, mode: int) -> dict:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"fixture:" + rel.encode("utf-8"))
                os.chmod(p, mode)
                return {"path": str(p), "sha256": P.sha256_file(p), "size": p.stat().st_size}
            man["candidate"]["binaries"] = {
                "server_host": entry("bin/server/Lingran.ServerHost", 0o750),
                "serverhost_dll": entry("bin/server/Lingran.ServerHost.dll", 0o640),
                "server_libmsquic": entry("bin/server/libmsquic.so.2", 0o640),
                "cli": entry("bin/cli/lingran", 0o750),
            }
            man["upstream"]["binaries"] = {
                "tsubasa_tun": entry("bin/upstream/tsubasa-tun", 0o750),
                "yamabiko": entry("bin/upstream/yamabiko", 0o750),
            }
            checked = P.verify_binary_entries(man, root)
            self.assertTrue(checked["candidate.server_host"]["executable_required"])
            self.assertTrue(checked["candidate.cli"]["executable_required"])
            self.assertTrue(checked["upstream.binaries.tsubasa_tun"]["executable_required"])
            self.assertTrue(checked["upstream.binaries.yamabiko"]["executable_required"])
            self.assertFalse(checked["candidate.serverhost_dll"]["executable_required"])
            self.assertFalse(checked["candidate.server_libmsquic"]["executable_required"])
            os.chmod(root / "bin/server/Lingran.ServerHost", 0o644)
            with self.assertRaises(P.C1Error): P.verify_binary_entries(man, root)
            os.chmod(root / "bin/server/Lingran.ServerHost", 0o750)
            os.chmod(root / "bin/server/Lingran.ServerHost.dll", 0o666)
            with self.assertRaises(P.C1Error): P.verify_binary_entries(man, root)


if __name__ == "__main__":
    unittest.main()
