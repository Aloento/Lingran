"""Deterministic tests for run.py: scenario registry, CLI args, payloads and loopback helpers.

Nothing here needs the upstream checkouts, Go or dotnet. Loopback echo/SOCKS5 tests use
in-process mock servers on ephemeral 127.0.0.1 ports.
"""
import argparse
import contextlib
import io
import socket
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run  # noqa: E402
from run import Harness, HarnessError, Netns, Scenario, TcpEcho, UdpEcho  # noqa: E402


class RegistryTests(unittest.TestCase):
    def test_pins_are_exact(self):
        self.assertEqual(run.PINNED_TSUBASA, "14fe23b6c97e052e3ea99b532b4bebc17daf7b01")
        self.assertEqual(run.PINNED_YAMABIKO, "f1d997df287856a0b1fd35ba2fb879c212d7e290")

    def test_scenario_table_is_well_formed(self):
        self.assertEqual(len(run.SCENARIOS), 34)
        names = [scenario.name for scenario in run.SCENARIOS]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(names), set(run.SCENARIO_BY_NAME))
        for scenario in run.SCENARIOS:
            self.assertIsNotNone(scenario.run, scenario.name)
            self.assertTrue(scenario.summary, scenario.name)
            self.assertTrue(scenario.tools, scenario.name)
            for role in scenario.roles:
                self.assertIn(role, run.cli_contract.ROLES, scenario.name)
            for gate in scenario.gates:
                self.assertIn(gate, run.GATES, scenario.name)

    def test_every_role_is_exercised_by_some_scenario(self):
        used = {role for scenario in run.SCENARIOS for role in scenario.roles}
        self.assertEqual(used, set(run.cli_contract.ROLES))

    def test_expected_scenario_families_exist(self):
        names = set(run.SCENARIO_BY_NAME)
        for expected in (
            'streams-driver-tcp-upstream-to-our-server',
            'streams-driver-udp-upstream-to-our-server',
            'streams-yamabiko-tcp-upstream-to-our-server',
            'streams-yamabiko-udp-upstream-to-our-server',
            'streams-our-client-tcp-to-upstream-server',
            'streams-our-client-udp-to-upstream-server',
            'streams-obfs-driver-tcp-upstream-to-our-server',
            'streams-obfs-driver-udp-upstream-to-our-server',
            'streams-obfs-tls-driver-tcp-upstream-to-our-server',
            'streams-obfs-tls-driver-udp-upstream-to-our-server',
            'streams-obfs-our-client-tcp-to-upstream-server',
            'streams-obfs-our-client-udp-to-upstream-server',
            'streams-obfs-tls-our-client-tcp-to-upstream-server',
            'streams-obfs-tls-our-client-udp-to-upstream-server',
            'streams-look-driver-tcp-upstream-to-our-server',
            'streams-look-driver-udp-upstream-to-our-server',
            'streams-look-our-client-tcp-to-upstream-server',
            'streams-look-our-client-udp-to-upstream-server',
            'streams-look-rest-driver-upstream-to-our-server',
            'streams-look-rest-our-client-to-upstream-server',
            'streams-multipath-driver-upstream-to-our-server',
            'streams-multipath-driver-look-upstream-to-our-server',
            'streams-multipath-our-client-to-upstream-server',
            'streams-multipath-look-our-client-to-upstream-server',
            'faketcp-ipv6-streams-upstream-to-our-relay',
            'faketcp-ipv6-streams-our-client-to-upstream-relay',
            'vpn-rawip-driver-icmpv4-to-our-gateway',
            'vpn-rawip-driver-icmpv6-to-our-gateway',
            'vpn-rawip-driver-udp-to-our-gateway',
            'vpn-rawip-driver-two-clients-to-our-gateway',
            'vpn-upstream-tun-client-to-our-gateway',
            'vpn-our-tun-client-to-upstream-tun-server',
            'vpn-multi-client-upstream-to-our-gateway',
            'negative-streams-client-against-packet-only-upstream',
        ):
            self.assertIn(expected, names)

    def test_stream_modes_are_explicit(self):
        for mode in ('tcp', 'udp'):
            self.assertEqual(run.SCENARIO_BY_NAME[f'streams-driver-{mode}-upstream-to-our-server'].params['mode'], mode)
            self.assertEqual(run.SCENARIO_BY_NAME[f'streams-our-client-{mode}-to-upstream-server'].params['mode'], mode)
            self.assertEqual(run.SCENARIO_BY_NAME[f'streams-yamabiko-{mode}-upstream-to-our-server'].params['mode'], mode)
        self.assertEqual(run.SCENARIO_BY_NAME['streams-yamabiko-udp-upstream-to-our-server'].params, {'mode': 'udp'})

    def test_privilege_gates_only_on_real_tun_and_faketcp(self):
        for name in ('faketcp-ipv6-streams-upstream-to-our-relay', 'faketcp-ipv6-streams-our-client-to-upstream-relay'):
            self.assertEqual(run.SCENARIO_BY_NAME[name].gates, ('faketcp-ipv6',))
        for name in ('vpn-upstream-tun-client-to-our-gateway', 'vpn-multi-client-upstream-to-our-gateway'):
            self.assertEqual(run.SCENARIO_BY_NAME[name].gates, ('vpn-netns',))
        self.assertEqual(run.SCENARIO_BY_NAME['vpn-our-tun-client-to-upstream-tun-server'].gates, ('vpn-tun-netns',))
        self.assertEqual(run.SCENARIO_BY_NAME['vpn-rawip-driver-icmpv4-to-our-gateway'].gates, ())
        self.assertEqual(run.SCENARIO_BY_NAME['vpn-rawip-driver-icmpv6-to-our-gateway'].gates, ())
        self.assertEqual(run.SCENARIO_BY_NAME['vpn-rawip-driver-two-clients-to-our-gateway'].gates, ())
        self.assertEqual(run.SCENARIO_BY_NAME['vpn-rawip-driver-udp-to-our-gateway'].gates, ('host-ipv4',))
        for name in ('streams-driver-tcp-upstream-to-our-server', 'negative-streams-client-against-packet-only-upstream'):
            self.assertEqual(run.SCENARIO_BY_NAME[name].gates, ())

    def test_scenario_tools_are_upstream_binaries_or_generated_drivers(self):
        for scenario in run.SCENARIOS:
            for gate in scenario.gates:
                self.assertIn(gate, run.GATES, scenario.name)
            for tool in scenario.tools:
                self.assertTrue(
                    tool.startswith('tsubasa-') or tool == 'yamabiko' or tool in run.drivers.DRIVER_SOURCES,
                    (scenario.name, tool),
                )

    def test_rawip_scenarios_use_the_packet_client_driver(self):
        for name in ('vpn-rawip-driver-icmpv4-to-our-gateway', 'vpn-rawip-driver-icmpv6-to-our-gateway',
                     'vpn-rawip-driver-udp-to-our-gateway', 'vpn-rawip-driver-two-clients-to-our-gateway'):
            scenario = run.SCENARIO_BY_NAME[name]
            self.assertEqual(scenario.roles, ('vpn-gateway',), name)
            self.assertEqual(scenario.tools, ('interop-rawip-client',), name)

    def test_select_scenarios_all_subset_order_and_dedupe(self):
        self.assertEqual(len(run.select_scenarios([])), len(run.SCENARIOS))
        chosen = run.select_scenarios([
            'streams-driver-udp-upstream-to-our-server',
            'streams-driver-tcp-upstream-to-our-server',
            'streams-driver-udp-upstream-to-our-server',
        ])
        self.assertEqual(
            [scenario.name for scenario in chosen],
            ['streams-driver-udp-upstream-to-our-server', 'streams-driver-tcp-upstream-to-our-server'],
        )

    def test_select_scenarios_rejects_unknown(self):
        with self.assertRaises(HarnessError):
            run.select_scenarios(["not-a-scenario"])


class ArgumentTests(unittest.TestCase):
    def test_defaults(self):
        args = run.build_parser().parse_args([])
        self.assertEqual(args.scenario, [])
        self.assertEqual(args.echo_timeout, 30.0)
        self.assertEqual(args.base_bytes, 2048)
        self.assertEqual(args.stream_bytes, 131072)
        self.assertEqual(args.datagram_bytes, 512)
        self.assertEqual(args.datagram_count, 8)
        self.assertFalse(args.strict)
        self.assertFalse(args.no_build)
        self.assertFalse(args.try_provisional)
        self.assertFalse(args.allow_other_upstream)
        self.assertFalse(args.allow_modified_yamabiko)

    def test_repeatable_scenario_and_flags(self):
        args = run.build_parser().parse_args(
            ["--scenario", "a", "--scenario", "b", "--strict", "--no-build", "--try-provisional"]
        )
        self.assertEqual(args.scenario, ["a", "b"])
        self.assertTrue(args.strict and args.no_build and args.try_provisional)

    def test_datagram_bytes_above_one_packet_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                run.main(["--datagram-bytes", "1201"])
        self.assertEqual(ctx.exception.code, 2)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                run.main(["--datagram-bytes", "8"])
        self.assertEqual(ctx.exception.code, 2)

    def test_list_and_list_roles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(run.main(["--list"]), 0)
        text = out.getvalue()
        self.assertIn("vpn-rawip-driver-icmpv4-to-our-gateway", text)
        self.assertIn("streams-yamabiko-udp-upstream-to-our-server", text)
        self.assertIn("faketcp-ipv6-streams-upstream-to-our-relay", text)
        self.assertIn("vpn-multi-client-upstream-to-our-gateway", text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(run.main(["--list-roles"]), 0)
        text = out.getvalue()
        self.assertIn("vpn-gateway", text)
        self.assertIn("streams-server", text)

    def test_unknown_scenario_exits_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = run.main(["--scenario", "not-a-scenario"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown scenario", err.getvalue())

    def test_default_dirs_follow_shared_tmp_for_worktrees(self):
        if run.REPO_ROOT.parent.name == "worktrees":
            shared = run.REPO_ROOT.parent.parent
            self.assertEqual(run.default_work_dir().parent, shared)
            self.assertEqual(run.default_log_dir().parent, shared)
            self.assertEqual(run.default_upstream_path().parent, shared / "upstream-research")
            self.assertEqual(run.default_yamabiko_path().parent, shared / "upstream-research")

    def test_default_shared_tmp_falls_back_to_temp_outside_worktree(self):
        original = run.REPO_ROOT
        try:
            run.REPO_ROOT = Path("/somewhere/checkout/src")  # not under tmp/worktrees
            self.assertEqual(run.default_work_dir().parent.name, "tsubasa-interop-tmp")
            self.assertEqual(run.default_work_dir().parent.parent, Path(tempfile.gettempdir()))
            self.assertEqual(run.default_log_dir().parent.name, "tsubasa-interop-tmp")
        finally:
            run.REPO_ROOT = original


class PayloadTests(unittest.TestCase):
    def test_echo_payload_is_deterministic_and_sized(self):
        a = run.echo_payload(2048)
        self.assertEqual(len(a), 2048)
        self.assertEqual(a, run.echo_payload(2048))
        self.assertTrue(a.startswith(b"tsubasa-interop-echo-v1:"))
        self.assertEqual(run.echo_payload(10), b"tsubasa-interop-echo-v1:"[:10])
        self.assertEqual(len(run.echo_payload(17)), 17)
        with self.assertRaises(ValueError):
            run.echo_payload(0)

    def test_datagram_payloads_vary_by_index(self):
        first = run.datagram_payload(0, 512)
        second = run.datagram_payload(1, 512)
        self.assertEqual(len(first), 512)
        self.assertNotEqual(first, second)
        self.assertEqual(first, run.datagram_payload(0, 512))

    def test_stream_payload(self):
        self.assertEqual(len(run.stream_payload(4096)), 4096)
        self.assertEqual(run.stream_payload(4096), run.stream_payload(4096))


class DriverOutputParsingTests(unittest.TestCase):
    def stub(self):
        return types.SimpleNamespace(stream_bytes=131072, datagram_bytes=512, datagram_count=8)

    def tcp_text(self):
        return (
            "HANDSHAKE start_ms=4 streams=true datagrams=true paths=1 rests=false\n"
            "RESULT mode=tcp target=127.0.0.1:1 payload_bytes=131072 echoed_bytes=131072 "
            "sha256=abc equal=true elapsed_ms=9 phase=initial\n"
            "PATHS total=1 active=1 active_ids=0 active_sent=131072\n"
            "INTEROP PASS (upstream relay.Client OpenStream <-> streams target <-> TCP echo)\n"
        )

    def udp_text(self):
        return (
            "HANDSHAKE start_ms=4 streams=true datagrams=true paths=1 rests=false\n"
            "RESULT mode=udp target=127.0.0.1:1 datagrams=8 payload_bytes=512 sha256=abc equal=true elapsed_ms=9 phase=initial\n"
            "PATHS total=1 active=1 active_ids=0 active_sent=4096\n"
            "INTEROP PASS (upstream relay.Client OpenUDP <-> streams target <-> UDP echo)\n"
        )

    def test_valid_tcp_and_udp_outputs_pass(self):
        problems, summary = run._driver_problems(self.stub(), self.tcp_text(), False)
        self.assertEqual(problems, [])
        self.assertIn("mode=tcp", summary)
        problems, summary = run._driver_problems(self.stub(), self.udp_text(), True)
        self.assertEqual(problems, [])
        self.assertIn("datagrams=8", summary)

    def test_missing_or_mismatched_output_fails(self):
        problems, _ = run._driver_problems(self.stub(), self.tcp_text().replace("equal=true", "equal=false"), False)
        self.assertTrue(any("equal=true" in p for p in problems))
        problems, _ = run._driver_problems(self.stub(), self.tcp_text().replace("INTEROP PASS", "INTEROP FAIL"), False)
        self.assertTrue(any("INTEROP PASS" in p for p in problems))
        problems, _ = run._driver_problems(self.stub(), self.tcp_text().replace("echoed_bytes=131072", "echoed_bytes=5"), False)
        self.assertTrue(any("echoed_bytes=131072" in p for p in problems))
        problems, _ = run._driver_problems(self.stub(), self.udp_text(), False)
        self.assertTrue(any("mode=tcp" in p for p in problems))
        problems, _ = run._driver_problems(self.stub(), self.tcp_text(), True)
        self.assertTrue(any("mode=udp" in p for p in problems))
        problems, _ = run._driver_problems(self.stub(), "garbage", False)
        self.assertTrue(problems)

    def test_legacy_problems_detects_old_protocols(self):
        self.assertEqual(run._legacy_problems("our log", "post-quantum exchange complete"), [])
        found = run._legacy_problems("our log", "negotiated TSMS/1 with tslv/1")
        self.assertEqual(len(found), 4)

    def test_multipath_obfs_look_handshake_evidence_is_checked(self):
        text = self.tcp_text()
        handshake = (
            "HANDSHAKE start_ms=5 streams=true datagrams=true obfs=true obfs_prefix=tls "
            "look= look_name= paths=3 rests=false\n"
        )
        text = text.replace("HANDSHAKE start_ms=4 streams=true datagrams=true paths=1 rests=false\n", handshake)
        text = text.replace("PATHS total=1 active=1", "PATHS total=3 active=2")
        problems, summary = run._driver_problems(self.stub(), text, False, expected_paths=3, obfs_prefix="tls")
        self.assertEqual(problems, [])
        bad, _ = run._driver_problems(self.stub(), text.replace("active=2", "active=0"), False, expected_paths=3)
        self.assertTrue(any("no active path" in p for p in bad))
        bad, _ = run._driver_problems(self.stub(), text.replace("paths=3", "paths=1", 1), False, expected_paths=3)
        self.assertTrue(any("lacks paths=3" in p for p in bad))
        bad, _ = run._driver_problems(self.stub(), text, False, expected_paths=3, obfs_prefix="none")
        self.assertTrue(any("obfs_prefix=none" in p for p in bad))
        look_text = text.replace("look= look_name=", "look=quic look_name=example.com").replace(
            "obfs=true obfs_prefix=tls ", "obfs=false obfs_prefix= "
        )
        problems, _ = run._driver_problems(self.stub(), look_text, False, expected_paths=3, look="quic")
        self.assertEqual(problems, [])
        bad, _ = run._driver_problems(self.stub(), look_text.replace("look=quic", "look=tls"), False, look="quic")
        self.assertTrue(any("lacks look=quic" in p for p in bad))

    def test_rest_requires_both_phases_and_resume_evidence(self):
        text = self.tcp_text().replace("rests=false", "rests=true")
        second = text.splitlines()[1].replace("phase=initial", "phase=resumed")
        text = text.replace(
            text.splitlines()[2] + "\n",
            second + "\nREST wait_ms=32000 rests=true\nREST resumed mode=tcp\n" + text.splitlines()[2] + "\n",
        )
        problems, _ = run._driver_problems(self.stub(), text, False, rests=True)
        self.assertEqual(problems, [])
        missing = text.replace("REST resumed mode=tcp\n", "").replace("phase=resumed", "phase=initial")
        bad, _ = run._driver_problems(self.stub(), missing, False, rests=True)
        self.assertTrue(any("RESULT phases" in p for p in bad))
        self.assertTrue(any("REST resumed" in p for p in bad))

    def test_upstream_server_path_lines_are_parsed_and_checked(self):
        text = "session 4 paths (* carries traffic): 0* 0.0% 1ms | 1* 0.0% 2ms | 2 measuring\n"
        self.assertEqual(run._upstream_path_summary(text), (3, 2, "0* 0.0% 1ms | 1* 0.0% 2ms | 2 measuring"))
        self.assertIsNone(run._upstream_path_summary("session 4 up for 127.0.0.1:1"))

    def test_upstream_path_evidence_wakes_once_after_throttled_short_snapshot(self):
        class Proc:
            def __init__(self):
                self.value = "session 4 paths (* carries traffic): 0* measuring | 1 measuring\n"

            def text(self):
                return self.value

        proc = Proc()
        wakes = []

        def wake():
            wakes.append(1)
            proc.value += "session 4 paths (* carries traffic): 0* 0.0% 3ms | 1 measuring | 2 measuring\n"

        problems, detail = run._wait_for_upstream_path_evidence(proc, 3, timeout=1.0, wake=wake, throttle=0.0)
        self.assertEqual(problems, [])
        self.assertEqual(detail, "upstream_paths=3 active=1")
        self.assertEqual(wakes, [1])

    def test_upstream_path_evidence_does_not_wake_when_first_snapshot_is_complete(self):
        class Proc:
            def text(self):
                return "session 4 paths (* carries traffic): 0* 0.0% 3ms | 1 measuring | 2 measuring\n"

        wakes = []
        problems, detail = run._wait_for_upstream_path_evidence(
            Proc(), 3, timeout=0.2, wake=lambda: wakes.append(1), throttle=0.0
        )
        self.assertEqual(problems, [])
        self.assertEqual(detail, "upstream_paths=3 active=1")
        self.assertEqual(wakes, [])

    def test_upstream_path_evidence_still_requires_all_paths_after_wake(self):
        class Proc:
            def text(self):
                return "session 4 paths (* carries traffic): 0* measuring | 1 measuring\n"

        wakes = []
        problems, detail = run._wait_for_upstream_path_evidence(
            Proc(), 3, timeout=0.2, wake=lambda: wakes.append(1), throttle=0.0
        )
        self.assertEqual(detail, "")
        self.assertEqual(len(problems), 1)
        self.assertIn("total=2 active=1, want total=3", problems[0])
        self.assertIn("0* measuring | 1 measuring", problems[0])
        self.assertEqual(wakes, [1])

    def test_upstream_path_evidence_reports_snapshot_without_active_path(self):
        class Proc:
            def text(self):
                return "session 4 paths (* carries traffic): 0 measuring | 1 measuring | 2 measuring\n"

        problems, _ = run._wait_for_upstream_path_evidence(
            Proc(), 3, timeout=0.2, wake=lambda: None, throttle=0.0
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("total=3 active=0, want total=3", problems[0])

    def test_upstream_path_evidence_without_wake_or_snapshot_keeps_failing(self):
        class Proc:
            def __init__(self, value):
                self.value = value

            def text(self):
                return self.value

        problems, _ = run._wait_for_upstream_path_evidence(
            Proc("session 4 up for 127.0.0.1:1\n"), 3, timeout=0.1
        )
        self.assertEqual(problems, ["upstream relay log lacks 'paths (* carries traffic):' evidence"])
        problems, _ = run._wait_for_upstream_path_evidence(
            Proc("session 4 paths (* carries traffic): 0* measuring | 1 measuring\n"), 3, timeout=0.1
        )
        self.assertIn("total=2 active=1, want total=3", problems[0])

        def broken_wake():
            raise TimeoutError("echo timed out")

        problems, _ = run._wait_for_upstream_path_evidence(
            Proc("session 4 paths (* carries traffic): 0* measuring | 1 measuring\n"),
            3, timeout=0.1, wake=broken_wake, throttle=0.0,
        )
        self.assertEqual(problems, ["multipath path-evidence wake exchange failed: TimeoutError: echo timed out"])


class LoopbackHelperTests(unittest.TestCase):
    def test_free_port_is_usable(self):
        port = run.free_port("udp", "ipv4")
        self.assertIsInstance(port, int)
        self.assertTrue(0 < port < 65536)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("127.0.0.1", port))
        finally:
            sock.close()

    def test_udp_echo_roundtrip(self):
        echo = UdpEcho()
        try:
            payload = run.echo_payload(512)
            data, attempts = run.udp_exchange(("127.0.0.1", echo.port), payload, 3.0)
            self.assertEqual(data, payload)
            self.assertGreaterEqual(attempts, 1)
            self.assertGreaterEqual(echo.received, 1)
        finally:
            echo.close()

    def test_udp_exchange_without_responder_times_out(self):
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(("127.0.0.1", 0))
        try:
            data, attempts = run.udp_exchange(("127.0.0.1", sink.getsockname()[1]), b"x" * 32, 0.4)
        finally:
            sink.close()
        self.assertIsNone(data)
        self.assertGreaterEqual(attempts, 1)

    def test_tcp_echo_echoes_until_half_close(self):
        echo = TcpEcho()
        try:
            sock = socket.create_connection(("127.0.0.1", echo.port), timeout=3.0)
            payload = run.stream_payload(4096)
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            received = bytearray()
            while len(received) < len(payload):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                received.extend(chunk)
            sock.close()
            self.assertEqual(bytes(received), payload)
        finally:
            echo.close()


class _AcceptLoop(threading.Thread):
    """Tiny TCP server driven by a per-connection handler (for SOCKS5 helper tests)."""

    def __init__(self, handler):
        super().__init__(daemon=True)
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.errors = []
        self.start()

    def run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(10)
            self.handler(conn)
        except Exception as exc:  # noqa: BLE001
            self.errors.append(exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=1.0)


def _socks_connect_handler(conn, reply_code=0):
    greeting = run._recv_exact(conn, 3)
    assert greeting == b"\x05\x01\x00", greeting
    conn.sendall(b"\x05\x00")
    header = run._recv_exact(conn, 10)
    assert header[:4] == b"\x05\x01\x00\x01", header
    conn.sendall(b"\x05" + bytes([reply_code]) + b"\x00\x01" + socket.inet_aton("127.0.0.1") + (0).to_bytes(2, "big"))
    if reply_code != 0:
        return
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        conn.sendall(chunk)


class Socks5HelperTests(unittest.TestCase):
    def test_socks5_tcp_echo_exchange_with_mock_proxy(self):
        server = _AcceptLoop(_socks_connect_handler)
        try:
            run.socks5_tcp_echo_exchange("127.0.0.1", server.port, "127.0.0.1", 9, b"hello socks" * 100, timeout=5.0)
            self.assertEqual(server.errors, [])
        finally:
            server.close()

    def test_socks5_connect_reports_rejected_reply(self):
        server = _AcceptLoop(lambda conn: _socks_connect_handler(conn, reply_code=2))
        try:
            with self.assertRaises(run.Socks5Error) as ctx:
                run.socks5_connect("127.0.0.1", server.port, "127.0.0.1", 9, timeout=3.0)
            self.assertIn("not allowed by ruleset", str(ctx.exception))
        finally:
            server.close()

    def test_socks5_connect_reports_bad_greeting(self):
        def handler(conn):
            run._recv_exact(conn, 3)
            conn.sendall(b"\x05\xff")

        server = _AcceptLoop(handler)
        try:
            with self.assertRaises(run.Socks5Error) as ctx:
                run.socks5_connect("127.0.0.1", server.port, "127.0.0.1", 9, timeout=3.0)
            self.assertIn("greeting rejected", str(ctx.exception))
        finally:
            server.close()

    def test_socks5_udp_echo_exchange_with_mock_relay(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(0.2)
        udp_port = udp.getsockname()[1]
        stop = threading.Event()

        def udp_loop():
            while not stop.is_set():
                try:
                    data, peer = udp.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                udp.sendto(data, peer)

        def assoc_handler(conn):
            greeting = run._recv_exact(conn, 3)
            assert greeting == b"\x05\x01\x00"
            conn.sendall(b"\x05\x00")
            request = run._recv_exact(conn, 10)
            assert request[:4] == b"\x05\x03\x00\x01", request
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + udp_port.to_bytes(2, "big"))
            while conn.recv(16):  # hold the control connection open
                pass

        udp_thread = threading.Thread(target=udp_loop, daemon=True)
        udp_thread.start()
        server = _AcceptLoop(assoc_handler)
        try:
            run.socks5_udp_echo_exchange(
                "127.0.0.1", server.port, "127.0.0.1", 9, [b"one-datagram", b"two-datagram"], timeout=3.0
            )
            self.assertEqual(server.errors, [])
        finally:
            server.close()
            stop.set()
            udp.close()
            udp_thread.join(timeout=1.0)

    def test_socks5_udp_echo_exchange_times_out_when_dropped(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp_port = udp.getsockname()[1]

        def assoc_handler(conn):
            run._recv_exact(conn, 3)
            conn.sendall(b"\x05\x00")
            run._recv_exact(conn, 10)
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + udp_port.to_bytes(2, "big"))
            try:
                while conn.recv(16):
                    pass
            except OSError:
                pass

        server = _AcceptLoop(assoc_handler)
        try:
            with self.assertRaises(run.Socks5Error) as ctx:
                run.socks5_udp_echo_exchange("127.0.0.1", server.port, "127.0.0.1", 9, [b"dropped"], timeout=0.4)
            self.assertIn("no matching UDP echo", str(ctx.exception))
        finally:
            server.close()
            udp.close()


class HarnessLogicTests(unittest.TestCase):
    def bare_harness(self):
        h = Harness.__new__(Harness)
        h.results = []
        h.current = ""
        h._active = []
        h.allow_provisional = False
        return h

    def test_missing_role_is_a_fail_not_a_skip(self):
        h = self.bare_harness()
        R = run.cli_contract
        spec = R.RoleSpec('sim-missing', R.RoleStatus.MISSING, None, (), 'removed feature', 'no CLI path')
        with mock.patch.dict(R.ROLES, {'sim-missing': spec}):
            h.run_scenario(Scenario(name='blocked-vpn', summary='', roles=('sim-missing',)))
        result = h.results[-1]
        self.assertEqual(result['status'], 'FAIL')
        self.assertTrue(result['detail'].startswith('blocked: missing-feature [sim-missing]'), result['detail'])

    def test_awaiting_contract_role_is_a_fail(self):
        h = self.bare_harness()
        R = run.cli_contract
        spec = R.RoleSpec('sim-awaiting', R.RoleStatus.AWAITING_CONTRACT, 'relay', ('relay', '--x'),
                          'unfinished feature', 'flag not wired')
        with mock.patch.dict(R.ROLES, {'sim-awaiting': spec}):
            h.run_scenario(Scenario(name='blocked-streams', summary='', roles=('sim-awaiting',)))
        result = h.results[-1]
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('awaiting-contract [sim-awaiting]', result['detail'])

    def test_unknown_gate_is_a_harness_failure(self):
        h = self.bare_harness()
        scenario = Scenario(name="bogus-gate", summary="", roles=(), gates=("not-a-gate",))
        h.run_scenario(scenario)
        result = h.results[-1]
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("unknown gate", result["detail"])

    def test_counts_and_exit_codes(self):
        h = self.bare_harness()
        h.args = argparse.Namespace(strict=False)
        h.pins = {}
        h.notes = []
        h.run_dir = Path("logs")
        h.record("a", "PASS", "fine", 1.0)
        self.assertEqual(h.counts(), {"PASS": 1, "FAIL": 0, "SKIP": 0})
        self.assertEqual(h.exit_code(False), 0)
        self.assertEqual(h.exit_code(True), 0)
        h.record("b", "SKIP", "not root", 0.1)
        self.assertEqual(h.exit_code(False), 0)
        self.assertEqual(h.exit_code(True), 1)
        h.record("c", "FAIL", "missing", 0.2)
        self.assertEqual(h.exit_code(False), 1)
        text = h.summary_text()
        self.assertIn("total=3 pass=1 fail=1 skip=1", text)
        self.assertIn("SKIP b", text)
        doc = h.results_document()
        self.assertEqual(doc["counts"], {"PASS": 1, "FAIL": 1, "SKIP": 1})
        self.assertEqual([r["name"] for r in doc["results"]], ["a", "b", "c"])


class YamabikoConfigTests(unittest.TestCase):
    def test_exits_point_at_the_streams_server_and_keep_socks_listener(self):
        h = Harness.__new__(Harness)
        with tempfile.TemporaryDirectory() as td:
            h.run_dir = Path(td)
            cfg = h.write_yamabiko_config("demo", "secret", 41000, 42000)
            self.assertEqual(cfg.name, "demo--yamabiko.toml")
            text = cfg.read_text(encoding="utf-8")
        self.assertIn('password' + ' = "secret"', text)
        self.assertIn('exits = ["main=127.0.0.1:41000"]', text)
        self.assertIn('socks-listen = "127.0.0.1:42000"', text)
        self.assertNotIn("40000", text)
        self.assertIn("[streams]", text)
        self.assertIn("tcp = true", text)
        self.assertIn("udp = true", text)

    def test_yamabiko_scenario_exits_to_our_streams_server_port(self):
        import inspect
        src = inspect.getsource(run.run_streams_yamabiko_upstream_to_our_server)
        self.assertIn("write_yamabiko_config(sc.name, password, sp, socks_port)", src)
        self.assertNotIn("write_yamabiko_config(sc.name, password, echo.port", src)


class NetnsNameTests(unittest.TestCase):
    def test_names_and_exec_command(self):
        ns = Netns(types.SimpleNamespace(ip="ip"), "a", "10.250.0.1", "10.250.0.2")
        self.assertTrue(ns.name.startswith("tsi"))
        self.assertLessEqual(len(ns.name), 15)
        self.assertTrue(ns.host_if.startswith("vh"))
        self.assertTrue(ns.ns_if.startswith("vn"))
        self.assertEqual(ns.exec_command(["prog", "arg"]), ["ip", "netns", "exec", ns.name, "prog", "arg"])


class GatewayConfigAndProfileTests(unittest.TestCase):
    def test_gateway_config_is_the_strict_v4_server_document(self):
        doc = run.gateway_config('127.0.0.1', 15300, 'p' * 32, client_networks=['10.9.0.0/24'], local_addresses=['10.9.0.1'])
        self.assertEqual(doc['schema'], 'tsubasa-sharp.server.config')
        self.assertEqual(doc['version'], 4)
        self.assertEqual(doc['mode'], 'server')
        self.assertEqual(doc['transport'], 'udp')
        self.assertIs(doc['streams'], False)
        self.assertEqual(doc['peers'], [])
        self.assertEqual(doc['listen'], {'host': '127.0.0.1', 'port': 15300})
        self.assertEqual(doc['advertise'], {'host': '127.0.0.1', 'port': 15300})
        self.assertEqual(doc['password'], 'p' * 32)
        self.assertEqual((doc['fecGeneration'], doc['fecRepairs'], doc['harq'], doc['reorder']), (16, 0, False, False))
        gw = doc['gateway']
        self.assertEqual(gw['clientNetworks'], ['10.9.0.0/24'])
        self.assertEqual(gw['localAddresses'], ['10.9.0.1'])
        self.assertEqual(gw['allowedNetworks'], ['0.0.0.0/0', '::/0'])
        self.assertEqual(gw['dnsUpstream'], ['1.1.1.1', '9.9.9.9'])
        self.assertEqual(gw['maxPacketBytes'], 1500)
        self.assertIs(gw['enableIpv6'], False)
        self.assertIs(gw['clientToClient'], False)
        self.assertEqual(gw['maxSessions'], 16)
        self.assertEqual(gw['maxDeclaredPrefixesPerClient'], 4)
        self.assertEqual(set(doc), {'schema', 'version', 'mode', 'transport', 'streams', 'listen', 'advertise', 'name', 'password', 'fecGeneration', 'fecRepairs', 'harq', 'reorder', 'peers', 'gateway'})

    def test_gateway_config_overrides_are_propagated(self):
        doc = run.gateway_config('0.0.0.0', '15301', 'pw', client_networks=['10.9.0.0/24', '10.10.0.0/24'],
                                 local_addresses=['10.9.0.1'], enable_ipv6=True, client_to_client=True,
                                 max_sessions=8, allowed_networks=['10.9.0.0/24'], streams=True)
        gw = doc['gateway']
        self.assertEqual(gw['maxSessions'], 8)
        self.assertIs(gw['clientToClient'], True)
        self.assertIs(gw['enableIpv6'], True)
        self.assertEqual(gw['allowedNetworks'], ['10.9.0.0/24'])
        self.assertIs(doc['streams'], True)
        self.assertEqual(doc['listen']['port'], 15301)
        self.assertEqual(doc['advertise']['host'], '0.0.0.0')

    def test_client_profile_is_the_strict_v1_document(self):
        doc = run.client_profile('10.250.0.1', '15300')
        self.assertEqual(doc['schema'], 'tsubasa-sharp.client-profile')
        self.assertEqual(doc['version'], 1)
        self.assertEqual(set(doc), {'schema', 'version', 'profile'})
        profile = doc['profile']
        self.assertEqual(profile['serverHost'], '10.250.0.1')
        self.assertEqual(profile['serverPort'], 15300)
        self.assertEqual(profile['passwordEnvironmentVariable'], 'TSUBASA_INTEROP_PASSWORD')
        self.assertEqual(profile['obfsPrefix'], 'off')
        self.assertEqual((profile['fecGeneration'], profile['fecRepairs'], profile['harq'], profile['reorder']), (16, 0, False, False))
        self.assertEqual(set(profile), {'name', 'serverHost', 'serverPort', 'passwordEnvironmentVariable', 'fecGeneration', 'fecRepairs', 'harq', 'reorder', 'obfsPrefix'})


class TunControlParsingTests(unittest.TestCase):
    READY = {'v': 1, 'event': 'ready', 'command': 'tun', 'interface': 'ti1oa', 'ipv6': False, 'ipv6Mode': 'off',
             'ipv6Status': 'disabled', 'mtu': 1400, 'l3': True, 'backend': 'raw-ip-udp', 'transport': 'udp',
             'postQuantum': True, 'server': '10.250.0.1:15300'}

    def test_parse_tun_ready_finds_the_json_event_between_log_lines(self):
        import json
        text = 'starting tun\n' + json.dumps({'v': 1, 'event': 'stats', 'rx': 0}) + '\n' + json.dumps(self.READY) + '\nnot json\n'
        self.assertEqual(run.parse_tun_ready(text), self.READY)
        self.assertIsNone(run.parse_tun_ready('starting tun\nno control events'))
        self.assertIsNone(run.parse_tun_ready('{broken json}\n'))

    def test_tun_ready_problems_accepts_raw_ip_udp_post_quantum(self):
        problems, event = run.tun_ready_problems('log\n' + __import__('json').dumps(self.READY) + '\n')
        self.assertEqual(problems, [])
        self.assertEqual(event, self.READY)

    def test_tun_ready_problems_rejects_incomplete_or_wrong_events(self):
        import json
        problems, event = run.tun_ready_problems('no events')
        self.assertTrue(problems)
        self.assertIsNone(event)
        for key, value, needle in (('l3', False, 'l3=true'), ('backend', 'tcp', 'raw-ip-udp'),
                                   ('postQuantum', False, 'postQuantum=true'), ('transport', 'fake-tcp', 'transport'),
                                   ('command', 'serve', 'command')):
            ready = dict(self.READY)
            ready[key] = value
            problems, event = run.tun_ready_problems(json.dumps(ready))
            self.assertTrue(any(needle in p for p in problems), (key, problems))
            self.assertEqual(event, ready)


class RawIPDriverEvidenceTests(unittest.TestCase):
    GOOD = ('interop-rawip-client session 1: handshake round trip 1ms, post-quantum keys 2ms after it\n'
            'interop-rawip-client tunnel up, session 1 -> 127.0.0.1:15300\n'
            'HANDSHAKE start_ms=10 streams=false datagrams=false inner=10.9.0.2/32,fd09::2/128\n'
            'RESULT icmp4=ok gateway=10.9.0.1 client=10.9.0.2 bytes=40\n'
            'RESULT icmp6=ok gateway=fd09::1 client=fd09::2 bytes=40\n'
            'RESULT udp=ok target=172.16.0.221:9 client=10.9.0.2 datagrams=4 payload_bytes=256 sha256=ab\n'
            'INTEROP PASS (pinned upstream relay.NewPacketClient raw-IP PacketIO <-> gateway)\n')

    def test_good_evidence_passes_and_summarizes_lines(self):
        problems, details = run._rawip_driver_problems(self.GOOD, ('RESULT icmp4=ok',))
        self.assertEqual(problems, [])
        self.assertTrue(any(line.startswith('HANDSHAKE ') for line in details))
        self.assertTrue(any(line.startswith('RESULT icmp4=ok') for line in details))
        problems, details = run._rawip_driver_problems(self.GOOD, ('RESULT udp=ok',))
        self.assertEqual(problems, [])
        self.assertTrue(any('datagrams=4' in line for line in details))

    def test_streams_negotiated_with_packet_client_is_rejected(self):
        problems, _ = run._rawip_driver_problems(self.GOOD.replace('streams=false', 'streams=true'), ('RESULT icmp4=ok',))
        self.assertTrue(any('streams=false' in p for p in problems), problems)
        problems, _ = run._rawip_driver_problems(self.GOOD.replace('datagrams=false', 'datagrams=true'), ('RESULT icmp4=ok',))
        self.assertTrue(any('datagrams=false' in p for p in problems), problems)

    def test_missing_handshake_result_or_upstream_markers_are_reported(self):
        problems, _ = run._rawip_driver_problems(self.GOOD.replace('HANDSHAKE ', 'handshake '), ('RESULT icmp4=ok',))
        self.assertTrue(any('HANDSHAKE' in p for p in problems), problems)
        problems, _ = run._rawip_driver_problems(self.GOOD, ('RESULT icmp6=ok', 'RESULT udp_responder=ok'))
        self.assertTrue(any('RESULT udp_responder=ok' in p for p in problems), problems)
        problems, _ = run._rawip_driver_problems(self.GOOD.replace('post-quantum keys', 'plain keys'), ('RESULT icmp4=ok',))
        self.assertTrue(any('post-quantum keys' in p for p in problems), problems)
        problems, _ = run._rawip_driver_problems(self.GOOD.replace('tunnel up', 'session starting'), ('RESULT icmp4=ok',))
        self.assertTrue(any('tunnel up' in p for p in problems), problems)

    def test_gateway_log_evidence(self):
        self.assertEqual(run.GATEWAY_READY_MARKER, 'running protocol=latest-server transport=udp streams=False')
        good = 'tsubasa-sharp serve: ' + run.GATEWAY_READY_MARKER + ' listen=127.0.0.1:15300 state=s.json\n'
        self.assertEqual(run._gateway_log_problems(good), [])
        self.assertTrue(any(run.GATEWAY_READY_MARKER in p for p in run._gateway_log_problems('tsubasa-sharp serve: ready')))
        streams_on = good.replace('streams=False', 'streams=True')
        self.assertTrue(any('latest-server readiness line' in p for p in run._gateway_log_problems(streams_on)))
        legacy = run._gateway_log_problems(good + 'negotiated TSMS/1\n')
        self.assertTrue(any('tsms' in p for p in legacy), legacy)


class NetnsSetupAndWrapperTests(unittest.TestCase):
    def test_default_route_and_host_alias_become_ip_commands(self):
        ns = Netns(types.SimpleNamespace(ip='ip'), 'a', '10.250.0.1', '10.250.0.2', host_alias='10.252.0.1/24', default_route=True)
        calls = []
        ns._ip = lambda *args, **kwargs: calls.append(list(args))
        ns.setup()
        self.assertTrue(ns.created)
        self.assertIn(['addr', 'add', '10.252.0.1/24', 'dev', ns.host_if], calls)
        self.assertIn(['netns', 'exec', ns.name, 'ip', 'route', 'add', 'default', 'via', '10.250.0.1', 'dev', ns.ns_if], calls)
        self.assertIn(['netns', 'exec', ns.name, 'ip', 'addr', 'add', '10.250.0.2/24', 'dev', ns.ns_if], calls)
        ns.created = False

    def test_netns_without_flags_omits_alias_and_default_route(self):
        ns = Netns(types.SimpleNamespace(ip='ip'), 'b', '10.250.0.1', '10.250.0.2')
        calls = []
        ns._ip = lambda *args, **kwargs: calls.append(list(args))
        ns.setup()
        self.assertFalse(any('default' in call for call in calls), calls)
        self.assertFalse(any('10.252.0.1/24' in call for call in calls), calls)
        ns.created = False

    def test_ifname_is_short_enough_for_linux_interfaces(self):
        name = run._ifname('aa')
        self.assertTrue(name.startswith('ti'))
        self.assertLessEqual(len(name), 15)
        self.assertNotEqual(run._ifname('aa'), run._ifname('ab'))

    def test_our_tun_in_netns_wraps_with_private_resolvconf_mount(self):
        h = Harness.__new__(Harness)
        h.allow_provisional = False
        h.dotnet = 'dotnet'
        h.cli_dll = Path('TsubasaSharp.Cli.dll')
        captured = {}
        with tempfile.TemporaryDirectory() as td:
            h.run_dir = Path(td)
            h.current = 'vpn-our-tun'
            ns = types.SimpleNamespace(exec_command=lambda argv: ['ip', 'netns', 'exec', 'ns1', *argv])
            def fake_start(label, args, cwd=None):
                captured['label'] = label
                captured['args'] = [str(a) for a in args]
                captured['cwd'] = cwd
                return 'proc'
            h.start_proc = fake_start
            result = h.our_tun_in_netns(
                ns, 'our-tun', profile=Path(td) / 'profile.json', interface='ti1oa',
                address='10.9.0.2', password='pw', ipv6='off', run_seconds='90',
            )
            self.assertEqual(result, 'proc')
            args = captured['args']
            self.assertEqual(args[:6], ['ip', 'netns', 'exec', 'ns1', 'unshare', '--mount'])
            self.assertEqual(args[6:8], ['sh', '-c'])
            script = args[8]
            self.assertIn('mount --bind "$1" "$target"', script)
            resolv = Path(td) / 'vpn-our-tun--resolv.conf'
            self.assertEqual(args[10], str(resolv))
            self.assertEqual(resolv.read_text(encoding='utf-8'), 'nameserver 1.1.1.1\n')
            tail = args[11:]
            self.assertEqual(tail[:3], ['dotnet', 'TsubasaSharp.Cli.dll', 'tun'])
            for needle in ('--profile', str(Path(td) / 'profile.json'), '--interface', 'ti1oa', '--address', '10.9.0.2',
                           '--ipv6', 'off', '--linux-dns-backend', 'resolvconf', '--control', '--run-seconds', '90'):
                self.assertIn(needle, tail)
            self.assertEqual(captured['cwd'], run.REPO_ROOT)


if __name__ == '__main__':
    unittest.main()
