"""Tests for workload.py helpers (and a short real loopback smoke run)."""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import workload  # noqa: E402


class PacketTests(unittest.TestCase):
    def test_payload_pattern_is_deterministic_and_sized(self):
        a = workload.payload_pattern(256)
        b = workload.payload_pattern(256)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 256 - workload.HEADER.size)
        with self.assertRaises(ValueError):
            workload.payload_pattern(workload.HEADER.size + 4)

    def test_build_and_parse_roundtrip(self):
        body = workload.payload_pattern(512)
        packet = workload.build_packet(body, 1234, 1, 77, 999999)
        parsed = workload.parse_echo(packet, body, 1234)
        self.assertIsNotNone(parsed)
        phase, seq, sent, received = parsed
        self.assertEqual((phase, seq, sent), (1, 77, 999999))
        self.assertGreater(received, 0)

    def test_parse_rejects_wrong_run_payload_or_length(self):
        body = workload.payload_pattern(300)
        packet = workload.build_packet(body, 55, 1, 3, 10)
        self.assertIsNone(workload.parse_echo(packet, body, 56))
        self.assertIsNone(workload.parse_echo(packet + b"x", body, 55))
        mutated = bytearray(packet)
        mutated[-1] ^= 0xFF
        self.assertIsNone(workload.parse_echo(bytes(mutated), body, 55))
        truncated = packet[:-1]
        self.assertIsNone(workload.parse_echo(truncated, body, 55))

    def test_split_host_port(self):
        self.assertEqual(workload.split_host_port("127.0.0.1:41000"), ("127.0.0.1", 41000))
        self.assertEqual(workload.split_host_port("[::1]:8080"), ("::1", 8080))
        with self.assertRaises(ValueError):
            workload.split_host_port("nohost")


class StatsTests(unittest.TestCase):
    def test_percentile_nearest_rank(self):
        values = [1.0, 2.0, 3.0, 4.0, 5.0]
        self.assertIsNone(workload.percentile([], 0.5))
        self.assertEqual(workload.percentile(values, 0.50), 3.0)
        self.assertEqual(workload.percentile(values, 0.95), 5.0)
        self.assertEqual(workload.percentile(values, 0.01), 1.0)
        self.assertEqual(workload.percentile(values, 1.0), 5.0)

    def test_summarize_rtt_ms(self):
        rtts = [1_000_000, 2_000_000, 3_000_000, 4_000_000, 5_000_000]
        stats = workload.summarize_rtt_ms(rtts)
        self.assertEqual(stats["samples"], 5)
        self.assertEqual(stats["min"], 1.0)
        self.assertEqual(stats["max"], 5.0)
        self.assertAlmostEqual(stats["mean"], 3.0)
        self.assertEqual(stats["p50"], 3.0)
        self.assertEqual(stats["p95"], 5.0)
        empty = workload.summarize_rtt_ms([])
        self.assertEqual(empty["samples"], 0)
        self.assertIsNone(empty["p50"])


@unittest.skipUnless(os.environ.get("TSUBASA_PARITY_SKIP_NET_TESTS") != "1", "network tests disabled by env")
class LoopbackSmokeTest(unittest.TestCase):
    """One real echo + load on host loopback (roughly 1.5 s of traffic)."""

    def test_echo_and_load_paced(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        echo = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "workload.py"), "echo", "--listen", f"127.0.0.1:{port}"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            ready = echo.stdout.readline() if echo.stdout is not None else ""
            self.assertIn("ECHO_READY", ready, ready)
            with tempfile.TemporaryDirectory(prefix="pb-workload-test-") as tmp:
                report_path = Path(tmp) / "load.json"
                proc = subprocess.run(
                    [
                        sys.executable, "-u", str(ROOT / "workload.py"), "load",
                        "--target", f"127.0.0.1:{port}", "--report", str(report_path),
                        "--duration", "0.8", "--warmup", "0.2", "--drain", "0.4", "--pps", "200",
                        "--echo-timeline",
                    ],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr[-1000:] + proc.stdout[-1000:])
                for marker in ("PHASE measurement_begin", "PHASE measurement_end"):
                    self.assertIn(marker, proc.stdout)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["schema"], "tsubasa-parity-workload/1")
                self.assertGreater(report["sent"], 100)
                self.assertLess(report["sent"], 260)
                self.assertGreater(report["delivery_ratio"], 0.9)
                self.assertEqual(report["echoes_unique"], len(report["echoes"] or []))
                self.assertEqual(report["errors"]["invalid_packets"], 0)
                self.assertEqual(report["duplicates"], 0)
                self.assertGreater(report["rtt_ms"]["samples"], 100)
                self.assertIsNotNone(report["rtt_ms"]["p50"])
                self.assertGreater(report["delivered_mbps"], 0.0)
        finally:
            echo.kill()
            echo.wait(timeout=10)
            if echo.stdout is not None:
                echo.stdout.close()


class Socks5CodecTests(unittest.TestCase):
    def test_address_encoding_ipv4_ipv6_and_domain(self):
        self.assertEqual(workload._socks5_address("127.0.0.1", 8080), b"\x01\x7f\x00\x00\x01\x1f\x90")
        self.assertEqual(
            workload._socks5_address("::1", 80),
            b"\x04" + socket.inet_pton(socket.AF_INET6, "::1") + b"\x00\x50",
        )
        self.assertEqual(workload._socks5_address("example.com", 443), b"\x03\x0bexample.com\x01\xbb")
        with self.assertRaises(OSError):
            workload._socks5_address("x" * 256, 1)

    def test_udp_reply_unwraps_all_address_types_and_rejects_malformed(self):
        sock = workload.Socks5UdpSocket(None, b"", None)  # only _unwrap is exercised
        payload = b"echo payload"
        for header in (
            b"\x00\x00\x00\x01" + socket.inet_aton("10.252.0.1") + b"\x10\x01",
            b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "fd00::1") + b"\x10\x01",
            b"\x00\x00\x00\x03\x0bexample.com\x10\x01",
        ):
            self.assertEqual(sock._unwrap(header + payload), payload)
            self.assertEqual(sock._unwrap(header + b""), b"")
        for bad in (b"", b"\x00\x00\x00", b"\x01\x00\x00\x01" + b"\x00" * 6,
                    b"\x00\x00\x01\x01" + b"\x00" * 6, b"\x00\x00\x00\x02" + b"\x00" * 6,
                    b"\x00\x00\x00\x01" + b"\x00" * 5, b"\x00\x00\x00\x03\x05abc"):
            self.assertIsNone(sock._unwrap(bad))

    def test_recv_skips_malformed_datagrams_and_counts_them(self):
        class FakeUdp:
            def __init__(self):
                self.datagrams = [b"junk", b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + b"\x00\x01" + b"ok"]
            def recv(self, _limit):
                return self.datagrams.pop(0)
            def close(self):
                pass
        sock = workload.Socks5UdpSocket(FakeUdp(), b"", None)
        self.assertEqual(sock.recv(65535), b"ok")
        self.assertEqual(sock.dropped, 1)

    def test_udp_send_prefixes_reserved_fragment_and_destination(self):
        class FakeUdp:
            def __init__(self):
                self.sent = []
            def send(self, data):
                self.sent.append(data)
                return len(data)
        raw = FakeUdp()
        header = b"\x00\x00\x00" + workload._socks5_address("10.252.0.1", 41000)
        sock = workload.Socks5UdpSocket(raw, header, None)
        self.assertEqual(sock.send(b"payload"), 7)
        self.assertEqual(raw.sent, [header + b"payload"])
        self.assertEqual(raw.sent[0][:4], b"\x00\x00\x00\x01")

    def test_tcp_stream_frames_once_across_would_block_retry(self):
        class BlockingSendSocket:
            def __init__(self):
                self.wire = bytearray()
                self.blocked_once = False
            def send(self, data):
                if not self.blocked_once:
                    self.blocked_once = True
                    raise BlockingIOError
                take = min(len(data), 3)  # partial writes must also be handled
                self.wire.extend(data[:take])
                return take
            def recv(self, _limit):
                raise AssertionError("no reads expected")
            def close(self):
                pass
        raw = BlockingSendSocket()
        stream = workload.Socks5TcpStream(raw)
        self.assertEqual(stream.send(b"first"), 5)
        self.assertEqual(raw.wire, b"")  # buffered, not dropped
        self.assertEqual(stream.send(b"second"), 6)
        expected = struct.pack(">I", 5) + b"first" + struct.pack(">I", 6) + b"second"
        self.assertEqual(bytes(raw.wire), expected)

    def test_tcp_stream_reassembles_partial_and_coalesced_frames(self):
        a, b = socket.socketpair()
        a.settimeout(2.0)
        b.setblocking(False)
        stream = workload.Socks5TcpStream(b)
        first = b"one"
        second = b"two-two"
        wire = struct.pack(">I", len(first)) + first + struct.pack(">I", len(second)) + second
        try:
            # Fragment the first frame mid-header and mid-payload.
            a.sendall(wire[:2])
            with self.assertRaises(BlockingIOError):
                stream.recv(65535)
            a.sendall(wire[2:6])
            with self.assertRaises(BlockingIOError):
                stream.recv(65535)
            a.sendall(wire[6:])
            self.assertEqual(stream.recv(65535), first)
            self.assertEqual(stream.recv(65535), second)
        finally:
            stream.close()
            a.close()

    def test_tcp_stream_rejects_oversized_and_eof(self):
        a, b = socket.socketpair()
        a.settimeout(2.0)
        b.setblocking(False)
        stream = workload.Socks5TcpStream(b)
        try:
            a.sendall(struct.pack(">I", 4 * 1024 * 1024 + 1))
            with self.assertRaises(OSError):
                stream.recv(65535)
        finally:
            stream.close()
            a.close()
        a, b = socket.socketpair()
        a.settimeout(2.0)
        stream = workload.Socks5TcpStream(b)
        try:
            a.close()
            with self.assertRaises(ConnectionError):
                stream.recv(65535)
        finally:
            stream.close()


class TcpEchoServerTests(unittest.TestCase):
    def test_tcp_echo_reflects_fragmented_and_coalesced_frames(self):
        a, b = socket.socketpair()
        a.settimeout(2.0)
        thread = threading.Thread(target=workload._serve_tcp_echo, args=(b,), daemon=True)
        thread.start()
        first = struct.pack(">I", 3) + b"abc"
        second = struct.pack(">I", 5) + b"defgh"
        try:
            a.sendall(first + second[:6])
            self.assertEqual(workload._recv_exact(a, len(first)), first)
            a.sendall(second[6:])
            self.assertEqual(workload._recv_exact(a, len(second)), second)
        finally:
            a.close()
        thread.join(5)
        self.assertFalse(thread.is_alive())


def _read_socks_address(sock: socket.socket, atyp: int) -> tuple[str, int]:
    if atyp == 1:
        host = socket.inet_ntoa(workload._recv_exact(sock, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, workload._recv_exact(sock, 16))
    elif atyp == 3:
        size = workload._recv_exact(sock, 1)[0]
        host = workload._recv_exact(sock, size).decode("ascii")
    else:
        raise OSError(f"bad address type {atyp}")
    return host, struct.unpack(">H", workload._recv_exact(sock, 2))[0]


def _socks_reply(code: int, host: str, port: int) -> bytes:
    return b"\x05" + bytes([code]) + b"\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port)


def _udp_payload_offset(data: bytes) -> int | None:
    if len(data) < 4 or data[:3] != b"\x00\x00\x00":
        return None
    atyp, offset = data[3], 4
    if atyp == 1:
        offset += 4
    elif atyp == 4:
        offset += 16
    elif atyp == 3:
        if len(data) < 5:
            return None
        offset += 1 + data[4]
    else:
        return None
    return offset + 2 if offset + 2 <= len(data) else None


class _MockSocks5Proxy:
    """Minimal RFC 1928 no-auth proxy: TCP CONNECT relay and UDP ASSOCIATE relay."""

    def __init__(self, protocol: str, target: tuple[str, int]):
        self.protocol = protocol
        self.target = target
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.udp = None
        self.udp_port = None
        if protocol == "udp":
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.udp.settimeout(0.2)
            self.udp_port = self.udp.getsockname()[1]
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.stop.set()
        for sock in (self.listener, self.udp):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self.thread.join(3)

    def _accept_loop(self) -> None:
        self.listener.settimeout(0.2)
        while not self.stop.is_set():
            try:
                conn, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, peer), daemon=True).start()

    def _handle(self, conn: socket.socket, peer) -> None:
        conn.settimeout(10)
        try:
            greeting = workload._recv_exact(conn, 2)
            methods = workload._recv_exact(conn, greeting[1])
            if greeting[0] != 5 or 0 not in methods:
                return
            conn.sendall(b"\x05\x00")
            request = workload._recv_exact(conn, 4)
            host, port = _read_socks_address(conn, request[3])
            if request[0] != 5:
                return
            if request[1] == 1 and self.protocol == "tcp":
                upstream = socket.create_connection((host, port), timeout=5)
                local = upstream.getsockname()
                conn.sendall(_socks_reply(0, local[0], local[1]))
                self._relay(conn, upstream)
                upstream.close()
            elif request[1] == 3 and self.protocol == "udp" and self.udp is not None and self.udp_port is not None:
                conn.sendall(_socks_reply(0, "127.0.0.1", self.udp_port))
                self._udp_relay(peer[0])
            else:
                conn.sendall(_socks_reply(7, "127.0.0.1", 0))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        def pump(src, dst):
            try:
                while not self.stop.is_set():
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    dst.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        back = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        back.start()
        pump(client, upstream)
        back.join(2)

    def _udp_relay(self, control_ip: str) -> None:
        assert self.udp is not None
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.settimeout(0.5)
        try:
            while not self.stop.is_set():
                try:
                    data, addr = self.udp.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if addr[0] != control_ip:  # emulate yamabiko pinning the TCP peer IP
                    continue
                offset = _udp_payload_offset(data)
                if offset is None:
                    continue
                try:
                    upstream.sendto(data[offset:], self.target)
                    reply, _ = upstream.recvfrom(65535)
                except socket.timeout:
                    continue
                self.udp.sendto(data[:offset] + reply, addr)
        finally:
            upstream.close()


@unittest.skipUnless(os.environ.get("TSUBASA_PARITY_SKIP_NET_TESTS") != "1", "network tests disabled by env")
class Socks5ProxyLoadTests(unittest.TestCase):
    def _run_proxy_load(self, protocol: str) -> None:
        echo_cmd = "tcp-echo" if protocol == "tcp" else "echo"
        echo = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "workload.py"), echo_cmd, "--listen", "127.0.0.1:0"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        proxy = None
        try:
            ready = echo.stdout.readline() if echo.stdout is not None else ""
            self.assertIn("ECHO_READY", ready, ready)
            echo_info = json.loads(ready.split("ECHO_READY", 1)[1].strip())
            self.assertEqual(echo_info.get("protocol", "udp"), protocol)
            host, port = echo_info["listen"].rsplit(":", 1)
            self.assertEqual(host, "127.0.0.1")
            target_port = int(port)
            proxy = _MockSocks5Proxy(protocol, (host, target_port))
            proxy.start()
            with tempfile.TemporaryDirectory(prefix="pb-socks-test-") as tmp:
                report_path = Path(tmp) / "load.json"
                proc = subprocess.run(
                    [
                        sys.executable, "-u", str(ROOT / "workload.py"), "load",
                        "--target", f"127.0.0.1:{target_port}",
                        "--socks-proxy", f"127.0.0.1:{proxy.port}",
                        "--socks-protocol", protocol,
                        "--payload-bytes", "64", "--duration", "0.8", "--warmup", "0.2",
                        "--drain", "0.5", "--pps", "100", "--interval-ms", "100",
                        "--report", str(report_path),
                    ],
                    capture_output=True, text=True, timeout=40,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr[-1000:] + proc.stdout[-1000:])
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["schema"], "tsubasa-parity-workload/1")
                self.assertEqual(report["target"], f"127.0.0.1:{target_port}")
                self.assertEqual(report["payload_bytes"], 64)
                self.assertGreaterEqual(report["sent"], 40)
                self.assertGreater(report["delivery_ratio"], 0.9)
                self.assertEqual(report["echoes_unique"], report["sent"] - report["lost"])
                self.assertEqual(report["bytes_echoed"], report["echoes_unique"] * 64)
                self.assertEqual(report["errors"]["invalid_packets"], 0)
                self.assertEqual(report["errors"]["recv_errors"], 0)
                self.assertEqual(report["proxy"], {
                    "address": f"127.0.0.1:{proxy.port}",
                    "protocol": protocol,
                    "dropped_socks_datagrams": 0,
                })
                for marker in ("PHASE measurement_begin", "PHASE measurement_end"):
                    self.assertIn(marker, proc.stdout)
        finally:
            if proxy is not None:
                proxy.close()
            echo.kill()
            echo.wait(timeout=10)
            if echo.stdout is not None:
                echo.stdout.close()

    def test_load_through_socks5_tcp_connect(self):
        self._run_proxy_load("tcp")

    def test_load_through_socks5_udp_associate(self):
        self._run_proxy_load("udp")

    def test_load_parser_requires_matching_socks_flags(self):
        with tempfile.TemporaryDirectory(prefix="pb-socks-args-") as tmp:
            base = [sys.executable, str(ROOT / "workload.py"), "load", "--target", "127.0.0.1:1",
                    "--report", str(Path(tmp) / "r.json")]
            for extra in (["--socks-proxy", "127.0.0.1:2"], ["--socks-protocol", "udp"]):
                proc = subprocess.run(base + extra, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(proc.returncode, 0, proc.stdout)
                self.assertIn("requires", proc.stderr)


if __name__ == "__main__":
    unittest.main()
