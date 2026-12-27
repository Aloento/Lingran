#!/usr/bin/env python3
"""Latest-only upstream compatibility evidence harness for Tsubasa-Sharp.

What this is
------------
A reproducible scenario runner that starts the *real, pinned* upstream Go
binaries (AFK-in-RL/tsubasa @14fe23b6..., yamabiko @f1d997df...) next to the
Tsubasa-Sharp CLI built from this checkout, and records PASS/FAIL/SKIP with
evidence from both logs.

Rules the harness keeps (so it cannot report a false pass):

* Our command lines live only in cli_contract.py. A role that the current CLI
  does not implement is a FAIL with an explicit missing-feature /
  awaiting-contract reason, never a SKIP or PASS. Privilege/platform gates
  only SKIP scenarios whose our-side feature is already considered available.
* Stream scenarios require the echoed bytes *and* the negotiated caps line from our
  CLI (CapStream/CapDatagram/Cap310/Cap312, no private/legacy bits) *and* the PQ
  handshake markers. Missing caps evidence is a failure.
* Raw-IP VPN scenarios use the latest CLI only: "serve" gateway + "tun" client. An
  unprivileged generated Go driver built on the pinned upstream relay.NewPacketClient
  exercises our gateway; real tsubasa-tun / our tun trials need Linux network
  namespaces and skip truthfully when that privilege is absent. A missing local
  feature is always FAIL, never SKIP.
* Upstream sources/binaries never enter the repository: checkouts are only
  read (and verified at their pinned commit); Go builds go to the work
  directory under the shared tmp directory. The two small Go drivers are
  materialised from drivers.py below the work directory as needed.

Layout (defaults, all ignored by git because they are under tmp/):
  <shared tmp>/upstream-research/tsubasa    pinned upstream checkout
  <shared tmp>/upstream-research/yamabiko   pinned yamabiko checkout
  <shared tmp>/interop-latest-work          our CLI build + upstream binaries + drivers
  <shared tmp>/interop-latest-logs/interop-<timestamp>-<pid>/  per-run logs + results.json
  <shared tmp>/interop-latest-work/drivers/<name>/  generated driver sources (never committed)
  <shared tmp>/interop-latest-logs/<run>/           generated configs, state files, resolv.conf copies

Run from anywhere:
  python scripts/interop/upstream/run.py --list
  python scripts/interop/upstream/run.py
  python scripts/interop/upstream/run.py --scenario streams-driver-tcp-upstream-to-our-server
  python -m unittest discover -s scripts/interop/upstream/tests -v
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import cli_contract  # noqa: E402
import drivers  # noqa: E402
import parsing  # noqa: E402

REPO_ROOT = HERE.parents[2]
PINNED_TSUBASA = "14fe23b6c97e052e3ea99b532b4bebc17daf7b01"
PINNED_YAMABIKO = "f1d997df287856a0b1fd35ba2fb879c212d7e290"
IS_WINDOWS = os.name == "nt"
EXE_SUFFIX = ".exe" if IS_WINDOWS else ""
CLI_DLL_RELATIVE = Path("src/TsubasaSharp.Cli/bin/Release/net11.0/TsubasaSharp.Cli.dll")
CLI_CSPROJ_RELATIVE = Path("src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj")

# Log markers that prove the pinned post-quantum handshake happened on each side.
OUR_HANDSHAKE_MARKER = "post-quantum exchange complete"
UPSTREAM_CLIENT_MARKERS = ("post-quantum keys", "tunnel up")
LOOK_NAME = "example.com"
UPSTREAM_SERVER_MARKERS = (" up for ",)
# Markers that must never appear in our CLI logs for a latest public protocol run.
LEGACY_PROTOCOL_MARKERS = ("tsms/1", "tslv/1", "tslv", "tsms")
PACKET_ONLY_UPSTREAM_MARKER = "PACKET MODE, NOT STREAMS"

DEFAULT_ECHO_TIMEOUT = 30.0
DEFAULT_STREAM_BYTES = 131072
DEFAULT_DATAGRAM_BYTES = 512
DEFAULT_DATAGRAM_COUNT = 8
DEFAULT_BASE_BYTES = 2048
MAX_DRIVER_DATAGRAM_BYTES = 1200  # upstream stream.Conn.MaxDatagram() is under MaxWire (1452) minus overhead


class HarnessError(Exception):
    """Harness/setup problem (exit code 2), as opposed to a scenario FAIL (exit code 1)."""


def _is_admin_windows() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# --------------------------------------------------------------------------- capsules
# Small deterministic payload builders shared by the loopback echo helpers and
# the internal netns probe/responder entry points.

def echo_payload(size: int = DEFAULT_BASE_BYTES) -> bytes:
    """Deterministic payload of exactly size bytes for a UDP echo round trip."""
    seed = b"tsubasa-interop-echo-v1:"
    if size <= 0:
        raise ValueError("payload size must be positive")
    if size <= len(seed):
        return seed[:size]
    pattern = bytes(range(256))
    repeat = (size - len(seed) + 255) // 256
    return (seed + pattern * repeat)[:size]


def datagram_payload(index: int, size: int = DEFAULT_DATAGRAM_BYTES) -> bytes:
    return bytes(((index * 37 + j * 11 + 0x5A) & 0xFF) for j in range(size))


def stream_payload(size: int = DEFAULT_STREAM_BYTES) -> bytes:
    return bytes(((j * 31 + (j >> 8) * 17 + 0x5A) & 0xFF) for j in range(size))


class UdpEcho(threading.Thread):
    """UDP echo responder on an ephemeral port (IPv4)."""

    def __init__(self, host: str = "0.0.0.0") -> None:
        super().__init__(daemon=True)
        self.host = host
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.1)
        self.port: int = self.sock.getsockname()[1]
        self.received = 0
        self._stop = threading.Event()
        self.start()

    @property
    def addr(self) -> str:
        return f"{'127.0.0.1' if self.host == '0.0.0.0' else self.host}:{self.port}"

    def run(self) -> None:  # pragma: no cover - socket loop exercised by scenarios
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.received += 1
            try:
                self.sock.sendto(data, peer)
            except OSError:
                break

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        if self.is_alive():
            self.join(timeout=1.0)


class TcpEcho:
    """TCP echo server: echoes everything, then half-closes its write side."""

    def __init__(self, host: str = "127.0.0.1") -> None:
        self.host = host
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(32)
        self.sock.settimeout(0.1)
        self.port: int = self.sock.getsockname()[1]
        self.accepted = 0
        self.bytes_echoed = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    @property
    def addr(self) -> str:
        return f"{self.host}:{self.port}"

    def _accept_loop(self) -> None:  # pragma: no cover
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.accepted += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:  # pragma: no cover
        try:
            conn.settimeout(None)
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                conn.sendall(chunk)
                self.bytes_echoed += len(chunk)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


def free_port(kind: str = "udp", family: str = "ipv4") -> int:
    """An ephemeral port that was free a moment ago for kind/family."""
    socktype = socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
    af = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    sock = socket.socket(af, socktype)
    try:
        if kind != "udp":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("::1", 0) if family == "ipv6" else ("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def udp_exchange(
    target: tuple[str, int],
    payload: bytes,
    timeout: float,
    watch: list["Proc"] | None = None,
    interval: float = 0.2,
) -> tuple[bytes | None, int]:
    """Send payload to target until it echoes unchanged; returns (data, attempts)."""
    family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 0))
    sock.settimeout(0.3)
    attempts = 0
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if watch is not None and not any(proc.alive() for proc in watch):
                break
            attempts += 1
            try:
                sock.sendto(payload, target)
            except OSError:
                time.sleep(interval)
                continue
            try:
                data, _peer = sock.recvfrom(65535)
            except socket.timeout:
                time.sleep(interval)
                continue
            except OSError:
                time.sleep(interval)
                continue
            if data == payload:
                return data, attempts
            time.sleep(interval)
        return None, attempts
    finally:
        sock.close()


# --------------------------------------------------------------------------- SOCKS5
class Socks5Error(Exception):
    pass


_SOCKS5_REPLIES = {
    1: "general failure",
    2: "not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        try:
            chunk = sock.recv(count - len(buf))
        except socket.timeout as exc:
            raise Socks5Error(f"timed out after {len(buf)} of {count} bytes") from exc
        if not chunk:
            raise Socks5Error(f"connection closed after {len(buf)} of {count} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _read_socks_addr(sock: socket.socket, atyp: int) -> tuple[str, int]:
    if atyp == 1:
        host = socket.inet_ntoa(_recv_exact(sock, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
    elif atyp == 3:
        length = _recv_exact(sock, 1)[0]
        host = _recv_exact(sock, length).decode("utf-8", errors="replace")
    else:
        raise Socks5Error(f"unknown address type {atyp} in SOCKS5 reply")
    port = int.from_bytes(_recv_exact(sock, 2), "big")
    return host, port


def socks5_connect(
    proxy_host: str, proxy_port: int, target_host: str, target_port: int, timeout: float = 15.0
) -> socket.socket:
    """SOCKS5 no-auth CONNECT to an IPv4 target; returns the connected socket."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise Socks5Error(f"SOCKS5 greeting rejected: {greeting.hex()}")
        request = b"\x05\x01\x00\x01" + socket.inet_aton(target_host) + target_port.to_bytes(2, "big")
        sock.sendall(request)
        reply = _recv_exact(sock, 4)
        if reply[0] != 5:
            raise Socks5Error(f"bad SOCKS5 reply version 0x{reply[0]:02x}")
        if reply[1] != 0:
            raise Socks5Error(
                f"SOCKS5 CONNECT rejected: code {reply[1]} ({_SOCKS5_REPLIES.get(reply[1], 'unknown')})"
            )
        _read_socks_addr(sock, reply[3])
        return sock
    except Exception:
        sock.close()
        raise


def socks5_tcp_echo_exchange(
    proxy_host: str, proxy_port: int, target_host: str, target_port: int, payload: bytes, timeout: float = 45.0
) -> None:
    """CONNECT through the SOCKS5 proxy, send payload, require the identical echo."""
    sock = socks5_connect(proxy_host, proxy_port, target_host, target_port, timeout=min(15.0, timeout))
    try:
        sock.settimeout(timeout)
        sock.sendall(payload)
        got = _recv_exact(sock, len(payload))
        if got != payload:
            raise Socks5Error(f"TCP echo mismatch ({len(got)} of {len(payload)} bytes)")
    finally:
        sock.close()


def socks5_udp_associate(proxy_host: str, proxy_port: int, timeout: float = 15.0) -> tuple[socket.socket, tuple[str, int]]:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise Socks5Error(f"SOCKS5 greeting rejected: {greeting.hex()}")
        sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = _recv_exact(sock, 4)
        if reply[0] != 5 or reply[1] != 0:
            raise Socks5Error(f"SOCKS5 UDP ASSOCIATE rejected: {reply.hex()}")
        host, port = _read_socks_addr(sock, reply[3])
        if host in ("0.0.0.0", "::"):
            host = proxy_host
        if port == 0:
            raise Socks5Error("SOCKS5 UDP ASSOCIATE returned port 0")
        return sock, (host, port)
    except Exception:
        sock.close()
        raise


def socks5_udp_echo_exchange(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    payloads: list[bytes],
    timeout: float = 10.0,
) -> None:
    """UDP ASSOCIATE through the SOCKS5 proxy; require every payload echoed unchanged."""
    ctrl, relay = socks5_udp_associate(proxy_host, proxy_port, timeout=min(15.0, timeout))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    try:
        for index, payload in enumerate(payloads):
            header = b"\x00\x00\x00\x01" + socket.inet_aton(target_host) + target_port.to_bytes(2, "big")
            packet = header + payload
            matched = False
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and not matched:
                udp.sendto(packet, relay)
                slice_end = min(deadline, time.monotonic() + 0.35)
                while time.monotonic() < slice_end:
                    udp.settimeout(max(0.02, slice_end - time.monotonic()))
                    try:
                        data, _src = udp.recvfrom(65535)
                    except socket.timeout:
                        break
                    except OSError as exc:
                        raise Socks5Error(f"UDP socket error: {exc}") from exc
                    if len(data) < 10 or data[0] != 0 or data[1] != 0:
                        continue
                    if data[2] != 0:  # fragmented SOCKS5 UDP datagram: not used here
                        continue
                    atyp = data[3]
                    off = 4
                    if atyp == 1:
                        off += 4
                    elif atyp == 4:
                        off += 16
                    elif atyp == 3:
                        if len(data) < 5:
                            continue
                        off += 1 + data[4]
                    else:
                        continue
                    off += 2
                    if data[off:] == payload:
                        matched = True
                        break
            if not matched:
                raise Socks5Error(
                    f"no matching UDP echo via SOCKS5 UDP ASSOCIATE within {timeout:.1f}s "
                    f"(datagram {index + 1} of {len(payloads)}, {len(payload)} bytes)"
                )
    finally:
        udp.close()
        ctrl.close()


# --------------------------------------------------------------------------- internal helpers
# Used by the Linux-netns VPN scenarios to run a probe / responder inside a namespace.
# Also usable directly for debugging.

def internal_udp_probe(target: str, port: int, timeout: float, payload_hex: str) -> int:
    payload = bytes.fromhex(payload_hex)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    sock.settimeout(0.3)
    attempts = 0
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            attempts += 1
            try:
                sock.sendto(payload, (target, port))
            except OSError as exc:
                print(f"PROBE FAIL send: {exc}", flush=True)
                return 1
            try:
                data, _peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                print(f"PROBE FAIL recv: {exc}", flush=True)
                return 1
            if data == payload:
                print(f"PROBE PASS attempts={attempts} bytes={len(payload)}", flush=True)
                return 0
        print(f"PROBE FAIL no matching echo within {timeout:.0f}s attempts={attempts}", flush=True)
        return 1
    finally:
        sock.close()


def internal_udp_echo(port: int, timeout: float) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(0.2)
    print(f"ECHO READY port={port}", flush=True)
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                sock.sendto(data, peer)
            except OSError:
                break
    finally:
        sock.close()
    return 0


# --------------------------------------------------------------------------- gates
def probe_faketcp_ipv6() -> tuple[bool, str]:
    """IPv6 loopback usable AND the privilege fake-TCP needs."""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            sock.bind(("::1", 0))
        finally:
            sock.close()
    except OSError as exc:
        return False, f"IPv6 loopback is not usable: {exc}"
    if IS_WINDOWS:
        if not _is_admin_windows():
            return False, (
                "fake-TCP on Windows requires Administrator privileges plus WinDivert "
                "(current session is not elevated)"
            )
        return True, "elevated Windows session; IPv6 loopback usable (fake-TCP still depends on WinDivert)"
    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return False, f"fake-TCP needs raw sockets and routing access (root/CAP_NET_RAW; euid={euid})"
    return True, "root; IPv6 loopback usable"


def probe_host_ipv4() -> tuple[bool, str]:
    """Whether the host has a non-loopback IPv4 source address usable as a gateway forward target."""
    address = default_ipv4_address()
    if address is None:
        return False, (
            "no non-loopback IPv4 source address for a UDP route; the gateway's forwarder always blocks "
            "loopback destinations, so the public UDP target cannot be reached"
        )
    return True, f"host IPv4 source address {address}"


def probe_vpn_netns() -> tuple[bool, str]:
    """Raw-IP VPN scenarios put the TUN client in its own Linux network namespace."""
    if IS_WINDOWS:
        return False, (
            "raw-IP TUN VPN scenarios need separate IP stacks: they use a Linux network namespace "
            "(ip netns + veth) with root and /dev/net/tun; current platform is Windows"
        )
    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return False, f"root is required to create TUN devices and network namespaces (euid={euid})"
    if not shutil.which("ip"):
        return False, "iproute2 'ip' was not found (needed for ip netns)"
    if not Path("/dev/net/tun").exists():
        return False, "/dev/net/tun is not available in this environment"
    return True, "root with iproute2 and /dev/net/tun"


def probe_vpn_tun_netns() -> tuple[bool, str]:
    """Our tun in a netns uses --linux-dns-backend resolvconf: /etc/resolv.conf is bind-mounted in a private mount namespace."""
    ok, why = probe_vpn_netns()
    if not ok:
        return ok, why
    unshare = shutil.which("unshare")
    if not unshare:
        return False, "unshare(1) (util-linux) is required to isolate /etc/resolv.conf in a private mount namespace"
    try:
        proc = subprocess.run([unshare, "--mount", "true"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"cannot create a private mount namespace: {exc}"
    if proc.returncode != 0:
        return False, (
            "a private mount namespace is not available (unshare --mount failed: "
            + (proc.stderr or proc.stdout).strip().splitlines()[-1] + "); our tun would write /etc/resolv.conf"
        )
    return True, "root with iproute2, /dev/net/tun and unshare --mount (resolv.conf isolated)"


GATES: dict[str, Callable[[], tuple[bool, str]]] = {
    "vpn-netns": probe_vpn_netns,
    "vpn-tun-netns": probe_vpn_tun_netns,
    "faketcp-ipv6": probe_faketcp_ipv6,
    "host-ipv4": probe_host_ipv4,
}


class Netns:
    """A Linux network namespace joined to the host namespace by a veth pair."""

    def __init__(
        self,
        h: "Harness",
        tag: str,
        host_ip: str,
        ns_ip: str,
        *,
        host_alias: str | None = None,
        default_route: bool = False,
    ) -> None:
        self.h = h
        self.tag = tag
        self.host_ip = host_ip
        self.ns_ip = ns_ip
        self.host_alias = host_alias
        self.default_route = default_route
        short = f"{os.getpid() % 100000}{tag}"
        self.name = f"tsi{short}"
        self.host_if = f"vh{short}"
        self.ns_if = f"vn{short}"
        self.created = False

    def _ip(self, *args: str, check: bool = True, timeout: float = 20.0) -> subprocess.CompletedProcess:
        cmd = [self.h.ip, *args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=self.h.env)
        if check and proc.returncode != 0:
            raise HarnessError(
                f"netns setup failed (rc={proc.returncode}): {' '.join(cmd)}: {proc.stderr.strip() or proc.stdout.strip()}"
            )
        return proc

    def setup(self) -> None:
        self._ip("netns", "add", self.name)
        self.created = True
        self._ip("link", "add", self.host_if, "type", "veth", "peer", "name", self.ns_if)
        self._ip("link", "set", self.ns_if, "netns", self.name)
        self._ip("addr", "add", f"{self.host_ip}/24", "dev", self.host_if)
        if self.host_alias:
            self._ip("addr", "add", self.host_alias, "dev", self.host_if)
        self._ip("link", "set", self.host_if, "up")
        self._ip("netns", "exec", self.name, "ip", "link", "set", "lo", "up")
        self._ip("netns", "exec", self.name, "ip", "link", "set", self.ns_if, "up")
        self._ip("netns", "exec", self.name, "ip", "addr", "add", f"{self.ns_ip}/24", "dev", self.ns_if)
        if self.default_route:
            # Our tun's Linux platform reads the namespace default route to build loopback bypass routes.
            self._ip(
                "netns", "exec", self.name, "ip", "route", "add", "default",
                "via", self.host_ip, "dev", self.ns_if,
            )

    def teardown(self) -> None:
        if not self.created:
            return
        self.created = False
        try:
            self._ip("netns", "del", self.name, check=False)
        except Exception:
            pass

    def exec_command(self, argv: list[str]) -> list[str]:
        return [self.h.ip, "netns", "exec", self.name, *argv]


@dataclass
class Proc:
    label: str
    args: list[str]
    path: Path
    fh: Any
    popen: subprocess.Popen
    _stopped: bool = False

    def text(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def alive(self) -> bool:
        return self.popen.poll() is None

    def tail(self, lines: int = 4) -> str:
        content = [line for line in self.text().splitlines() if line.strip()]
        return " / ".join(content[-lines:]) if content else "<no output>"

    def stop(self, wait: float = 4.0) -> None:
        if self._stopped:
            return
        self._stopped = True
        try:
            if self.popen.poll() is None:
                try:
                    self.popen.terminate()
                except OSError:
                    pass
                try:
                    self.popen.wait(timeout=wait)
                except subprocess.TimeoutExpired:
                    try:
                        self.popen.kill()
                    except OSError:
                        pass
                    try:
                        self.popen.wait(timeout=wait)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            try:
                self.fh.close()
            except Exception:
                pass


# --------------------------------------------------------------------------- scenario model
@dataclass(frozen=True)
class Scenario:
    name: str
    summary: str
    roles: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    gates: tuple[str, ...] = ()
    run: Callable[["Harness", "Scenario"], None] | None = None
    params: dict[str, Any] = field(default_factory=dict)


def _tail_lines(text: str, count: int = 3) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    return " / ".join(lines[-count:]) if lines else "<no output>"


def _tail_of(procs: list[Proc]) -> str:
    return " | ".join(f"{proc.label}: {proc.tail(3)}" for proc in procs)


def _legacy_problems(label: str, text: str) -> list[str]:
    return [
        f"legacy protocol marker {marker!r} present in {label}"
        for marker in parsing.present_markers(text, LEGACY_PROTOCOL_MARKERS)
    ]


def _driver_problems(
    h: "Harness",
    text: str,
    udp_mode: bool,
    *,
    expected_paths: int = 1,
    obfs_prefix: str | None = None,
    look: str = "",
    rests: bool = False,
) -> tuple[list[str], str]:
    """Check the generated upstream-driver client output (see drivers.py)."""
    problems: list[str] = []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    handshake = next((line for line in lines if line.startswith("HANDSHAKE ")), "")
    results = [line for line in lines if line.startswith("RESULT ")]
    result = results[0] if results else ""
    if "INTEROP PASS" not in text:
        problems.append("upstream driver did not print INTEROP PASS")
    if not handshake:
        problems.append("upstream driver did not print a HANDSHAKE line")
    else:
        if "streams=true" not in handshake:
            problems.append("upstream driver HANDSHAKE lacks streams=true")
        if udp_mode and "datagrams=true" not in handshake:
            problems.append("upstream driver HANDSHAKE lacks datagrams=true")
        if f"paths={expected_paths}" not in handshake:
            problems.append(f"upstream driver HANDSHAKE lacks paths={expected_paths}")
        if obfs_prefix is not None:
            if "obfs=true" not in handshake:
                problems.append("upstream driver HANDSHAKE lacks obfs=true")
            if f"obfs_prefix={obfs_prefix}" not in handshake:
                problems.append(f"upstream driver HANDSHAKE lacks obfs_prefix={obfs_prefix}")
        if look and f"look={look}" not in handshake:
            problems.append(f"upstream driver HANDSHAKE lacks look={look}")
        if look and f"look_name={LOOK_NAME}" not in handshake:
            problems.append(f"upstream driver HANDSHAKE lacks look_name={LOOK_NAME}")
        if rests and "rests=true" not in handshake:
            problems.append("upstream driver HANDSHAKE lacks rests=true")
    if not results:
        problems.append("upstream driver did not print a RESULT line")
    else:
        for one in results:
            if "equal=true" not in one:
                problems.append("upstream driver RESULT lacks equal=true")
            if udp_mode:
                if "mode=udp" not in one:
                    problems.append("upstream driver RESULT lacks mode=udp")
                if f"datagrams={h.datagram_count}" not in one:
                    problems.append(f"upstream driver RESULT lacks datagrams={h.datagram_count}")
                if f"payload_bytes={h.datagram_bytes}" not in one:
                    problems.append(f"upstream driver RESULT lacks payload_bytes={h.datagram_bytes}")
            else:
                if "mode=tcp" not in one:
                    problems.append("upstream driver RESULT lacks mode=tcp")
                if f"payload_bytes={h.stream_bytes}" not in one:
                    problems.append(f"upstream driver RESULT lacks payload_bytes={h.stream_bytes}")
                if f"echoed_bytes={h.stream_bytes}" not in one:
                    problems.append(f"upstream driver RESULT lacks echoed_bytes={h.stream_bytes}")
    if rests:
        phases = set()
        for one in results:
            phase = re.search(r"\bphase=(\S+)", one)
            if phase:
                phases.add(phase.group(1))
        if phases != {"initial", "resumed"}:
            problems.append(f"upstream driver rest RESULT phases are {sorted(phases)}, want initial and resumed")
        if "REST wait_ms=" not in text:
            problems.append("upstream driver rest run lacks REST wait_ms=")
        if "REST resumed" not in text:
            problems.append("upstream driver rest run lacks REST resumed")
    paths_line = next((line for line in lines if line.startswith("PATHS ")), "")
    if not paths_line:
        problems.append("upstream driver did not print a PATHS line")
    elif expected_paths:
        match = re.search(r"\btotal=(\d+)", paths_line)
        active = re.search(r"\bactive=(\d+)", paths_line)
        active_sent = re.search(r"\bactive_sent=(\d+)", paths_line)
        if not match or int(match.group(1)) != expected_paths:
            problems.append(f"upstream driver PATHS total does not equal {expected_paths}: {paths_line}")
        if not active or int(active.group(1)) < 1:
            problems.append(f"upstream driver PATHS has no active path: {paths_line}")
        if not active_sent or int(active_sent.group(1)) <= 0:
            problems.append(f"upstream driver PATHS has no traffic on an active path: {paths_line}")
    summary_parts = [handshake] + results
    if paths_line:
        summary_parts.append(paths_line)
    summary = " ".join(part for part in summary_parts if part)
    return problems, summary


def _upstream_path_summary(text: str) -> tuple[int, int, str] | None:
    """Latest upstream server path line: (open paths, paths carrying traffic, detail)."""
    found: tuple[int, int, str] | None = None
    marker = "paths (* carries traffic):"
    for line in text.splitlines():
        if marker not in line:
            continue
        detail = line.split(marker, 1)[1].strip()
        parts = [part.strip() for part in detail.split("|") if part.strip()]
        active = sum(1 for part in parts if re.match(r"^\d+\*", part))
        if found is None or len(parts) >= found[0]:
            found = (len(parts), active, detail)
    return found


UPSTREAM_PATH_LOG_SECONDS = 10.0


def _wait_for_upstream_path_evidence(
    proc: Proc,
    want: int,
    timeout: float = 12.0,
    *,
    wake: Callable[[], None] | None = None,
    throttle: float = UPSTREAM_PATH_LOG_SECONDS + 0.5,
) -> tuple[list[str], str]:
    """Wait for upstream's throttled 'paths (* carries traffic)' line and check it.

    The upstream relay logs a path snapshot only when its multipath loop wakes, and at
    most once per its 10-second path-log interval. The first wake comes from the first
    authenticated packet on a new path, which can be processed before the last extra
    path's datagram; the first snapshot can therefore list fewer paths (for example
    "0* measuring | 1 measuring" for a 3-path session). Once the session is idle the
    relay may never wake again to log its next snapshot.

    When such an incomplete snapshot is present, wait past that interval and call
    wake() once to put a little traffic on the same session. That wakes the relay so
    its next snapshot lists every path it has really opened. Passing still requires
    upstream itself to report exactly want open paths with traffic on at least one.
    """
    def poll(seconds: float, stop_on_incomplete: bool) -> tuple[tuple[int, int, str] | None, bool]:
        deadline = time.monotonic() + seconds
        while True:
            snapshot = _upstream_path_summary(proc.text())
            if snapshot is not None and snapshot[0] == want and snapshot[1] > 0:
                return snapshot, True
            if stop_on_incomplete and snapshot is not None and wake is not None:
                return snapshot, False
            if time.monotonic() >= deadline:
                return snapshot, False
            time.sleep(0.25)

    snapshot, confirmed = poll(timeout, stop_on_incomplete=True)
    if confirmed:
        return [], f"upstream_paths={snapshot[0]} active={snapshot[1]}"  # type: ignore[index]
    if snapshot is not None and wake is not None:
        # The snapshot was emitted no later than now, so this wait is safely past the
        # relay's throttle before the traffic pulse asks it to log another one.
        time.sleep(throttle)
        try:
            wake()
        except Exception as exc:  # noqa: BLE001
            return [f"multipath path-evidence wake exchange failed: {type(exc).__name__}: {exc}"], ""
        snapshot, confirmed = poll(timeout, stop_on_incomplete=False)
        if confirmed:
            return [], f"upstream_paths={snapshot[0]} active={snapshot[1]}"  # type: ignore[index]
    if snapshot is None:
        return ["upstream relay log lacks 'paths (* carries traffic):' evidence"], ""
    return [
        f"upstream relay path evidence has total={snapshot[0]} active={snapshot[1]}, want total={want} active>=1: {snapshot[2]}"
    ], ""


# --------------------------------------------------------------------------- latest CLI config builders
# Pure functions (unit-tested) that build the documents the latest CLI consumes:
#   serve --config FILE   -> tsubasa-sharp.server.config v4 (mode server)
#   tun --profile FILE    -> tsubasa-sharp.client-profile v1

GATEWAY_READY_MARKER = "running protocol=latest-server transport=udp streams=False"


def gateway_config(
    listen_host: str,
    listen_port: int,
    password: str,
    *,
    client_networks: list[str],
    local_addresses: list[str],
    allowed_networks: list[str] | None = None,
    enable_ipv6: bool = False,
    client_to_client: bool = False,
    max_sessions: int = 16,
    max_declared_prefixes_per_client: int = 4,
    streams: bool = False,
) -> dict[str, Any]:
    """Build a strict tsubasa-sharp.server.config v4 server/gateway document."""
    return {
        "schema": "tsubasa-sharp.server.config",
        "version": 4,
        "mode": "server",
        "transport": "udp",
        "streams": bool(streams),
        "listen": {"host": listen_host, "port": int(listen_port)},
        "advertise": {"host": listen_host, "port": int(listen_port)},
        "name": "interop-gateway",
        "password": password,
        "fecGeneration": 16,
        "fecRepairs": 0,
        "harq": False,
        "reorder": False,
        "peers": [],
        "gateway": {
            "allowedNetworks": list(allowed_networks if allowed_networks is not None else ["0.0.0.0/0", "::/0"]),
            "clientNetworks": list(client_networks),
            "localAddresses": list(local_addresses),
            # Fixed public resolvers by documentation range rule: dnsUpstream needs unicast literals.
            "dnsUpstream": ["1.1.1.1", "9.9.9.9"],
            "maxPacketBytes": 1500,
            "maxSessions": int(max_sessions),
            "maxDeclaredPrefixesPerClient": int(max_declared_prefixes_per_client),
            "enableIpv6": bool(enable_ipv6),
            "clientToClient": bool(client_to_client),
        },
    }


def client_profile(server_host: str, server_port: int, *, password_env: str = "TSUBASA_INTEROP_PASSWORD", name: str = "interop") -> dict[str, Any]:
    """Build a strict tsubasa-sharp.client-profile v1 document for our tun command."""
    return {
        "schema": "tsubasa-sharp.client-profile",
        "version": 1,
        "profile": {
            "name": name,
            "serverHost": server_host,
            "serverPort": int(server_port),
            "passwordEnvironmentVariable": password_env,
            "fecGeneration": 16,
            "fecRepairs": 0,
            "harq": False,
            "reorder": False,
            "obfsPrefix": "off",
        },
    }


def parse_tun_ready(text: str) -> dict[str, Any] | None:
    """The first newline-delimited --control JSON event whose event is 'ready'."""
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("event") == "ready":
            return event
    return None


def tun_ready_problems(text: str) -> tuple[list[str], dict[str, Any] | None]:
    """Check that our tun --control log proves the raw-IP data plane started."""
    event = parse_tun_ready(text)
    if event is None:
        return ["our tun log has no JSON 'ready' event from --control (raw-IP data plane not proven)"], None
    problems: list[str] = []
    if event.get("command") != "tun":
        problems.append(f"tun ready event has unexpected command={event.get('command')!r}")
    if event.get("l3") is not True:
        problems.append("tun ready event does not report l3=true")
    if event.get("backend") != "raw-ip-udp":
        problems.append(f"tun ready event reports backend={event.get('backend')!r}, expected 'raw-ip-udp'")
    if event.get("transport") != "udp":
        problems.append(f"tun ready event reports transport={event.get('transport')!r}, expected 'udp'")
    if event.get("postQuantum") is not True:
        problems.append("tun ready event does not report postQuantum=true")
    return problems, event


def default_ipv4_address() -> str | None:
    """The host source address for an IPv4 UDP route (no packet is sent). None if loopback-only."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("1.1.1.1", 9))
            address = sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        return None
    if not address or address == "0.0.0.0" or address.startswith("127."):
        return None
    return address


def _wait_running_state(path: Path, timeout: float) -> dict[str, Any] | None:
    """Serve writes tsubasa-sharp.service-state v1 state=running; wait for it after the ready log."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            doc = None
        if isinstance(doc, dict) and doc.get("state") == "running" and doc.get("schema") == "tsubasa-sharp.service-state":
            return doc
        time.sleep(0.1)
    return None


def _gateway_log_problems(log: str) -> list[str]:
    problems: list[str] = []
    if GATEWAY_READY_MARKER not in log:
        problems.append("our VPN gateway log lacks its latest-server readiness line (" + GATEWAY_READY_MARKER + ")")
    problems.extend(_legacy_problems("our VPN gateway log", log))
    return problems


def _rawip_driver_problems(text: str, required_prefixes: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Parse the pinned upstream relay.NewPacketClient driver's evidence lines."""
    problems: list[str] = []
    details: list[str] = []
    handshake = next((line for line in text.splitlines() if line.startswith("HANDSHAKE ")), None)
    if handshake is None:
        problems.append("raw-IP driver did not print a HANDSHAKE line (pinned upstream relay.NewPacketClient)")
    else:
        details.append(handshake)
        for field in ("streams=false", "datagrams=false"):
            if field not in handshake:
                problems.append(f"raw-IP handshake must not negotiate streams or datagrams; expected {field!r}: {handshake}")
        if "inner=" not in handshake:
            problems.append("raw-IP handshake line lacks the declared inner addresses: " + handshake)
    for prefix in required_prefixes:
        line = next((item for item in text.splitlines() if item.startswith(prefix)), None)
        if line is None:
            problems.append(f"missing driver evidence line starting with {prefix!r}")
        else:
            details.append(line)
    for marker in parsing.missing_markers(text, UPSTREAM_CLIENT_MARKERS):
        problems.append(f"missing {marker!r} in the pinned upstream raw-IP driver log")
    return problems, details


# --------------------------------------------------------------------------- Cap312 stream scenarios
# --------------------------------------------------------------------------- Cap312 stream scenarios
def run_streams_driver_upstream_to_our_server(h: "Harness", sc: Scenario) -> None:
    """Pinned upstream relay.Client (generated driver) opens TCP/UDP streams to our server."""
    params = sc.params
    udp_mode = params.get("mode") == "udp"
    obfs_prefix: str | None = params.get("obfs_prefix")
    look = str(params.get("look", ""))
    paths = int(params.get("paths", 1))
    rests = bool(params.get("rests", False))
    idle = float(params.get("idle", 0.0))
    password = h.password(sc.name)
    echo: UdpEcho | TcpEcho = UdpEcho() if udp_mode else TcpEcho()
    look_site: UdpEcho | None = None
    procs: list[Proc] = []
    problems: list[str] = []
    detail_parts: list[str] = []
    our: Proc | None = None
    driver_text = ""
    driver_rc: int | None = None
    target = f"127.0.0.1:{echo.port}"
    try:
        try:
            if look:
                look_site = UdpEcho()
            sp = free_port("udp")
            role = "streams-server-look" if look else "streams-server"
            our_args: dict[str, str] = {"listen": f"127.0.0.1:{sp}", "password": password}
            if look and look_site is not None:
                our_args["look_site"] = f"127.0.0.1:{look_site.port}"
            our = h.our(role, "our-streams-server", **our_args)
            procs.append(our)
            if not h.wait_for_log(our, "ready", 30.0, casefold=True):
                problems.append("our streams server did not log readiness ('ready') within 30s")
            else:
                args = [
                    h.tool("interop-stream-client"), "-server", f"127.0.0.1:{sp}",
                    "-password", password, "-target", target,
                ]
                if obfs_prefix is not None:
                    args += ["-obfs"]
                    if obfs_prefix:
                        args += ["-obfs-prefix", obfs_prefix]
                if look:
                    args += ["-look", look, "-look-name", LOOK_NAME]
                if paths > 1:
                    args += ["-paths", str(paths)]
                if rests:
                    args += ["-rests"]
                if idle > 0:
                    args += ["-idle", f"{idle:g}s"]
                args += ["-timeout", "150s" if idle > 0 else "60s"]
                if udp_mode:
                    args += ["-udp", "-size", str(h.datagram_bytes), "-count", str(h.datagram_count)]
                else:
                    args += ["-size", str(h.stream_bytes)]
                driver_rc, driver_text, _path = h.run_logged(
                    "upstream-stream-client", args, 180.0 if idle > 0 else 90.0
                )
                if driver_rc != 0:
                    problems.append(f"upstream stream driver exited with rc={driver_rc}")
        except cli_contract.CliContractError as exc:
            problems.append(f"blocked: {exc}")
        time.sleep(0.15)
    finally:
        for proc in procs:
            proc.stop()
        echo.close()
        if look_site is not None:
            look_site.close()

    if obfs_prefix is not None:
        detail_parts.append(f"obfs_prefix={obfs_prefix}")
    if look:
        detail_parts.append(f"look={look} look_name={LOOK_NAME}")
    if paths > 1:
        detail_parts.append(f"multipath={paths}")
    if idle > 0:
        detail_parts.append(f"idle_seconds={idle:g}")

    our_log = our.text() if our is not None else ""
    if driver_text:
        driver_bad, driver_summary = _driver_problems(
            h, driver_text, udp_mode, expected_paths=paths,
            obfs_prefix=obfs_prefix, look=look, rests=rests,
        )
        problems.extend(driver_bad)
        if driver_summary:
            detail_parts.append(driver_summary)
        for marker in parsing.missing_markers(driver_text, UPSTREAM_CLIENT_MARKERS):
            problems.append(f"missing {marker!r} in upstream driver log")
    if our is not None and our_log:
        for marker in parsing.missing_markers(our_log, (OUR_HANDSHAKE_MARKER,)):
            problems.append(f"missing {marker!r} in our server log")
        if not udp_mode and f"accepted target={target}" not in our_log:
            problems.append(f"missing 'accepted target={target}' in our server log")
        if rests and "look Back resumed session=" not in our_log:
            problems.append("missing 'look Back resumed session=' in our server log")
        report = parsing.assess_caps(
            our_log, parsing.STREAMS_REQUIRED_CAPS, allow_advertised_without_negotiated=True
        )
        problems.extend(report.problems)
        detail_parts.append(report.summary())
        problems.extend(_legacy_problems("our server log", our_log))
    if problems:
        detail = "; ".join(problems + detail_parts) + " || logs: " + _tail_of(procs)
        if driver_text:
            detail += " || driver: " + _tail_lines(driver_text, 3)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(detail_parts) + "; pq=post-quantum; caps=streams")


def run_streams_yamabiko_upstream_to_our_server(h: "Harness", sc: Scenario) -> None:
    """Pinned yamabiko proxy (SOCKS5 CONNECT / UDP ASSOCIATE) against our streams server."""
    udp_mode = sc.params.get("mode") == "udp"
    password = h.password(sc.name)
    echo: UdpEcho | TcpEcho = UdpEcho() if udp_mode else TcpEcho()
    procs: list[Proc] = []
    problems: list[str] = []
    detail_parts: list[str] = []
    our: Proc | None = None
    yam: Proc | None = None
    exchange_error: str | None = None
    try:
        try:
            sp = free_port("udp")
            socks_port = free_port("tcp")
            our = h.our("streams-server", "our-streams-server", listen=f"127.0.0.1:{sp}", password=password)
            procs.append(our)
            if not h.wait_for_log(our, "ready", 30.0, casefold=True):
                problems.append("our streams server did not log readiness ('ready') within 30s")
            else:
                cfg = h.write_yamabiko_config(sc.name, password, sp, socks_port)
                yam = h.start_proc("yamabiko", [h.tool("yamabiko"), "-config", str(cfg), "-v"], cwd=h.work_dir)
                procs.append(yam)
                if not h.wait_tcp_listener(yam, "127.0.0.1", socks_port, 30.0):
                    problems.append(f"yamabiko SOCKS5 listener 127.0.0.1:{socks_port} did not become ready")
                else:
                    try:
                        if udp_mode:
                            payloads = [datagram_payload(i, h.datagram_bytes) for i in range(h.datagram_count)]
                            socks5_udp_echo_exchange(
                                "127.0.0.1", socks_port, "127.0.0.1", echo.port, payloads, timeout=12.0
                            )
                            detail_parts.append(
                                f"socks5_udp_datagrams={len(payloads)} payload_bytes={h.datagram_bytes}"
                            )
                        else:
                            payload = stream_payload(h.stream_bytes)
                            socks5_tcp_echo_exchange(
                                "127.0.0.1", socks_port, "127.0.0.1", echo.port, payload, timeout=60.0
                            )
                            detail_parts.append(f"socks5_tcp_echo_bytes={len(payload)}")
                    except Exception as exc:  # noqa: BLE001 - report any SOCKS5/echo failure
                        exchange_error = f"{type(exc).__name__}: {exc}"
                        problems.append(
                            f"SOCKS5 {'UDP ASSOCIATE' if udp_mode else 'CONNECT'} exchange via yamabiko failed: {exchange_error}"
                        )
        except cli_contract.CliContractError as exc:
            problems.append(f"blocked: {exc}")
        time.sleep(0.15)
    finally:
        for proc in procs:
            proc.stop()
        echo.close()

    our_log = our.text() if our is not None else ""
    if our is not None and our_log:
        for marker in parsing.missing_markers(our_log, (OUR_HANDSHAKE_MARKER,)):
            problems.append(f"missing {marker!r} in our server log")
        if not udp_mode and exchange_error is None and f"accepted target=127.0.0.1:{echo.port}" not in our_log:
            problems.append(f"missing 'accepted target=127.0.0.1:{echo.port}' in our server log")
        report = parsing.assess_caps(
            our_log, parsing.STREAMS_REQUIRED_CAPS, allow_advertised_without_negotiated=True
        )
        problems.extend(report.problems)
        detail_parts.append(report.summary())
        problems.extend(_legacy_problems("our server log", our_log))
    if problems:
        detail = "; ".join(problems + detail_parts) + " || logs: " + _tail_of(procs)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(detail_parts) + "; upstream=yamabiko streams; pq=post-quantum")


def run_streams_our_client_to_upstream_server(h: "Harness", sc: Scenario) -> None:
    """Our SOCKS5 proxy (latest streams client role) against the pinned upstream relay (streams=true)."""
    params = sc.params
    udp_mode = params.get("mode") == "udp"
    look = str(params.get("look", ""))
    obfs = str(params.get("obfs", ""))
    paths = int(params.get("paths", 1))
    rests = bool(params.get("rests", False))
    idle = float(params.get("idle", 0.0))
    password = h.password(sc.name)
    echo: UdpEcho | TcpEcho = UdpEcho() if udp_mode else TcpEcho()
    procs: list[Proc] = []
    problems: list[str] = []
    detail_parts: list[str] = []
    relay: Proc | None = None
    our: Proc | None = None
    exchange_error: str | None = None
    role = "streams-client"
    if look and paths > 1:
        role = "streams-client-look-paths"
    elif look:
        role = "streams-client-look"
    elif obfs == "tls":
        role = "streams-client-obfs-tls"
    elif obfs:
        role = "streams-client-obfs"
    elif paths > 1:
        role = "streams-client-paths"
    try:
        try:
            relay = h.start_proc(
                "upstream-relay-server-driver",
                [
                    h.tool("interop-relay-server"), "-listen", "127.0.0.1:0",
                    "-password", password, "-streams=true",
                ],
                cwd=h.work_dir,
            )
            procs.append(relay)
            if not h.wait_for_log(relay, "READY", 25.0):
                problems.append("upstream relay driver did not print READY within 25s")
            else:
                match = re.search(r"READY udp=(\S+) streams=true", relay.text())
                if not match:
                    problems.append(
                        "could not parse 'READY udp=<addr> streams=true' from upstream relay driver: "
                        + _tail_lines(relay.text(), 2)
                    )
                else:
                    server = match.group(1)
                    socks_port = free_port("tcp")
                    client_args: dict[str, str] = {"listen": f"127.0.0.1:{socks_port}", "server": server, "password": password}
                    if look:
                        client_args["look_name"] = LOOK_NAME
                    if paths > 1:
                        client_args["paths"] = str(paths)
                    our = h.our(role, "our-socks5-client", **client_args)
                    procs.append(our)
                    if not h.wait_tcp_listener(our, "127.0.0.1", socks_port, 30.0):
                        problems.append(f"our SOCKS5 listener 127.0.0.1:{socks_port} did not become ready")
                    else:
                        try:
                            if udp_mode:
                                payloads = [datagram_payload(i, h.datagram_bytes) for i in range(h.datagram_count)]
                                socks5_udp_echo_exchange(
                                    "127.0.0.1", socks_port, "127.0.0.1", echo.port, payloads, timeout=12.0
                                )
                                detail_parts.append(
                                    f"socks5_udp_datagrams={len(payloads)} payload_bytes={h.datagram_bytes}"
                                )
                            else:
                                payload = stream_payload(h.stream_bytes)
                                socks5_tcp_echo_exchange(
                                    "127.0.0.1", socks_port, "127.0.0.1", echo.port, payload, timeout=60.0
                                )
                                detail_parts.append(f"socks5_tcp_echo_bytes={len(payload)}")
                                if rests:
                                    time.sleep(idle)
                                    resumed_payload = stream_payload(h.stream_bytes)
                                    socks5_tcp_echo_exchange(
                                        "127.0.0.1", socks_port, "127.0.0.1", echo.port,
                                        resumed_payload, timeout=60.0,
                                    )
                                    detail_parts.append(
                                        f"rest_waited_seconds={idle:g} resumed_tcp_echo_bytes={len(resumed_payload)}"
                                    )
                        except Exception as exc:  # noqa: BLE001
                            exchange_error = f"{type(exc).__name__}: {exc}"
                            problems.append(
                                f"SOCKS5 {'UDP ASSOCIATE' if udp_mode else 'CONNECT'} exchange via our client failed: {exchange_error}"
                            )
                        if exchange_error is None and paths > 1:
                            if udp_mode:
                                def wake_path_evidence() -> None:
                                    socks5_udp_echo_exchange(
                                        "127.0.0.1", socks_port, "127.0.0.1", echo.port,
                                        [datagram_payload(0, h.datagram_bytes)], timeout=12.0,
                                    )
                            else:
                                def wake_path_evidence() -> None:
                                    socks5_tcp_echo_exchange(
                                        "127.0.0.1", socks_port, "127.0.0.1", echo.port,
                                        b"multipath-path-evidence", timeout=30.0,
                                    )
                            path_problems, path_detail = _wait_for_upstream_path_evidence(
                                relay, paths, wake=wake_path_evidence,
                            )
                            problems.extend(path_problems)
                            if path_detail:
                                detail_parts.append(path_detail)
        except cli_contract.CliContractError as exc:
            problems.append(f"blocked: {exc}")
        time.sleep(0.15)
    finally:
        for proc in procs:
            proc.stop()
        echo.close()

    if obfs:
        detail_parts.append(f"obfs={obfs}")
    if look:
        detail_parts.append(f"look={look} look_name={LOOK_NAME}")
    if paths > 1:
        detail_parts.append(f"multipath={paths}")
    if idle > 0:
        detail_parts.append(f"idle_seconds={idle:g}")

    our_log = our.text() if our is not None else ""
    relay_log = relay.text() if relay is not None else ""
    if our is not None and our_log:
        for marker in parsing.missing_markers(our_log, (OUR_HANDSHAKE_MARKER,)):
            problems.append(f"missing {marker!r} in our client log")
        required = parsing.STREAMS_REQUIRED_CAPS | (parsing.CAP_BACK if rests else 0)
        report = parsing.assess_caps(our_log, required)
        problems.extend(report.problems)
        detail_parts.append(report.summary())
        problems.extend(_legacy_problems("our client log", our_log))
    if exchange_error is None and relay is not None and relay_log and not problems:
        for marker in parsing.missing_markers(relay_log, (" up for ",)):
            problems.append(f"missing {marker!r} in upstream relay driver log")
    if problems:
        detail = "; ".join(problems + detail_parts) + " || logs: " + _tail_of(procs)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(detail_parts) + "; upstream=relay.Client streams=true; pq=post-quantum")


# --------------------------------------------------------------------------- raw-IP VPN scenarios
# Our raw-IP VPN surface at the latest CLI is serve (gateway) plus tun (client).
# The pinned upstream NewPacketClient driver covers our gateway without any TUN
# privilege; real tsubasa-tun <-> serve/tun scenarios run inside Linux network
# namespaces and are gated by "vpn-netns" / "vpn-tun-netns" (SKIP elsewhere).
#
# Evidence for serve/tun paths: our gateway readiness line + service-state file,
# our tun --control ready JSON event (l3=true, backend=raw-ip-udp, postQuantum=true),
# the pinned upstream driver's own RESULT lines and tunnel-up markers, and the
# absence of legacy/private protocol markers. serve does not log caps= lines, so
# capability assertions for these roles come from the driver / ready event.


def _ifname(side: str) -> str:
    """Short, run-unique TUN interface name (Linux limit is 15 characters)."""
    return f"ti{os.getpid() % 100000}{side}"[:15]


def _start_gateway(h: "Harness", sc: Scenario, password: str, *, listen_host: str = "127.0.0.1", **kwargs: Any) -> tuple[Proc, int, Path]:
    port = free_port("udp")
    config = gateway_config(listen_host, port, password, **kwargs)
    config_path = h.run_dir / f"{sc.name}--gateway.json"
    config_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    state_path = h.run_dir / f"{sc.name}--gateway.state.json"
    proc = h.our("vpn-gateway", "our-vpn-gateway", config=str(config_path), state_file=str(state_path))
    return proc, port, state_path


def _await_gateway_ready(h: "Harness", proc: Proc, state_path: Path) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    details: list[str] = []
    if not h.wait_for_log(proc, GATEWAY_READY_MARKER, 20.0):
        problems.append("our VPN gateway did not log its latest-server readiness line within 20s")
        return problems, details
    state = _wait_running_state(state_path, 5.0)
    if state is None:
        problems.append(f"serve state file {state_path.name} did not report state=running (tsubasa-sharp.service-state v1)")
    else:
        details.append(f"serve_state={state.get('state')}")
    return problems, details


def run_vpn_rawip_icmpv4_to_our_gateway(h: "Harness", sc: Scenario) -> None:
    """Pinned upstream relay.NewPacketClient raw-IP driver -> our serve gateway ICMPv4 local address."""
    password = h.password(sc.name)
    problems: list[str] = []
    details: list[str] = []
    gw: Proc | None = None
    driver_text = ""
    try:
        gw, port, state = _start_gateway(
            h, sc, password, client_networks=["10.9.0.0/24"], local_addresses=["10.9.0.1"],
        )
        gp, gd = _await_gateway_ready(h, gw, state)
        problems += gp
        details += gd
        if not problems:
            rc, driver_text, _ = h.run_logged(
                "upstream-rawip-client",
                [
                    h.tool("interop-rawip-client"), "-server", f"127.0.0.1:{port}", "-password", password,
                    "-client-ip", "10.9.0.2", "-gateway-ip4", "10.9.0.1", "-timeout", "30s",
                ],
                45.0,
            )
            if rc != 0:
                problems.append(f"pinned upstream raw-IP driver exited with rc={rc}")
            dp, dd = _rawip_driver_problems(driver_text, ("INTEROP PASS", "RESULT icmp4=ok"))
            problems += dp
            details += dd
        problems += _gateway_log_problems(gw.text())
    finally:
        if gw is not None:
            gw.stop()
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of([gw] if gw else [])
        if driver_text:
            detail += " || driver: " + _tail_lines(driver_text, 4)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; tunnel=raw-ip; streams=false; datagrams=false; pq=post-quantum")


def run_vpn_rawip_icmpv6_to_our_gateway(h: "Harness", sc: Scenario) -> None:
    """Pinned upstream relay.NewPacketClient raw-IP driver -> our serve gateway ICMPv6 local address."""
    password = h.password(sc.name)
    problems: list[str] = []
    details: list[str] = []
    gw: Proc | None = None
    driver_text = ""
    try:
        gw, port, state = _start_gateway(
            h, sc, password, client_networks=["fd09::/64"], local_addresses=["fd09::1"], enable_ipv6=True,
        )
        gp, gd = _await_gateway_ready(h, gw, state)
        problems += gp
        details += gd
        if not problems:
            rc, driver_text, _ = h.run_logged(
                "upstream-rawip-client",
                [
                    h.tool("interop-rawip-client"), "-server", f"127.0.0.1:{port}", "-password", password,
                    "-client-ip6", "fd09::2", "-gateway-ip6", "fd09::1", "-timeout", "30s",
                ],
                45.0,
            )
            if rc != 0:
                problems.append(f"pinned upstream raw-IP driver exited with rc={rc}")
            dp, dd = _rawip_driver_problems(driver_text, ("INTEROP PASS", "RESULT icmp6=ok"))
            problems += dp
            details += dd
        problems += _gateway_log_problems(gw.text())
    finally:
        if gw is not None:
            gw.stop()
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of([gw] if gw else [])
        if driver_text:
            detail += " || driver: " + _tail_lines(driver_text, 4)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; tunnel=raw-ip; inner-ipv6=true; pq=post-quantum")


def run_vpn_rawip_udp_to_our_gateway(h: "Harness", sc: Scenario) -> None:
    """Pinned upstream raw-IP driver -> our gateway forwards UDP to a real host echo (NAT, non-loopback)."""
    password = h.password(sc.name)
    host_ip = default_ipv4_address()
    if host_ip is None:
        h.record(sc.name, "SKIP", "environment gate 'host-ipv4': no non-loopback IPv4 source address; the gateway blocks loopback destinations")
        return
    echo = UdpEcho()
    problems: list[str] = []
    details: list[str] = []
    gw: Proc | None = None
    driver_text = ""
    try:
        gw, port, state = _start_gateway(
            h, sc, password, client_networks=["10.9.0.0/24"], local_addresses=["10.9.0.1"],
            allowed_networks=["0.0.0.0/0"],
        )
        gp, gd = _await_gateway_ready(h, gw, state)
        problems += gp
        details += gd
        target = f"{host_ip}:{echo.port}"
        if not problems:
            rc, driver_text, _ = h.run_logged(
                "upstream-rawip-client",
                [
                    h.tool("interop-rawip-client"), "-server", f"127.0.0.1:{port}", "-password", password,
                    "-client-ip", "10.9.0.2", "-udp-target", target, "-udp-size", "256", "-udp-count", "4",
                    "-timeout", "30s",
                ],
                45.0,
            )
            if rc != 0:
                problems.append(f"pinned upstream raw-IP driver exited with rc={rc}")
            dp, dd = _rawip_driver_problems(driver_text, ("INTEROP PASS", "RESULT udp=ok"))
            problems += dp
            details += dd
            if f"target={target}" not in driver_text:
                problems.append(f"raw-IP UDP driver evidence does not name the host echo target {target}")
            if echo.received < 4:
                problems.append(f"host UDP echo received {echo.received} datagram(s) from the gateway, expected 4")
            else:
                details.append(f"host_echo_packets={echo.received}")
        problems += _gateway_log_problems(gw.text())
    finally:
        if gw is not None:
            gw.stop()
        echo.close()
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of([gw] if gw else [])
        if driver_text:
            detail += " || driver: " + _tail_lines(driver_text, 4)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + f"; host_echo={host_ip}; tunnel=raw-ip; pq=post-quantum")


def run_vpn_rawip_two_clients_to_our_gateway(h: "Harness", sc: Scenario) -> None:
    """Two pinned upstream raw-IP clients exchange UDP through our gateway's clientToClient hub."""
    password = h.password(sc.name)
    count = 4
    size = 200
    problems: list[str] = []
    details: list[str] = []
    gw: Proc | None = None
    responder: Proc | None = None
    probe_text = ""
    responder_text = ""
    try:
        gw, port, state = _start_gateway(
            h, sc, password, client_networks=["10.9.0.0/24"], local_addresses=["10.9.0.1"],
            allowed_networks=["0.0.0.0/0"], client_to_client=True, max_sessions=8,
        )
        gp, gd = _await_gateway_ready(h, gw, state)
        problems += gp
        details += gd
        if not problems:
            responder = h.start_proc(
                "upstream-rawip-client-responder",
                [
                    h.tool("interop-rawip-client"), "-server", f"127.0.0.1:{port}", "-password", password,
                    "-client-ip", "10.9.0.3", "-udp-responder", "-respond-count", str(count), "-timeout", "35s",
                ],
                cwd=h.work_dir,
            )
            if not h.wait_for_log(responder, "READY responder=10.9.0.3", 25.0):
                problems.append("raw-IP responder client did not report READY within 25s")
            else:
                rc, probe_text, _ = h.run_logged(
                    "upstream-rawip-client-probe",
                    [
                        h.tool("interop-rawip-client"), "-server", f"127.0.0.1:{port}", "-password", password,
                        "-client-ip", "10.9.0.2", "-udp-target", "10.9.0.3:9999", "-udp-size", str(size),
                        "-udp-count", str(count), "-timeout", "30s",
                    ],
                    45.0,
                )
                if rc != 0:
                    problems.append(f"pinned upstream raw-IP probe driver exited with rc={rc}")
                dp, dd = _rawip_driver_problems(probe_text, ("INTEROP PASS", "RESULT udp=ok target=10.9.0.3:9999"))
                problems += dp
                details += dd
                try:
                    responder_rc: int | None = responder.popen.wait(timeout=15.0)
                except subprocess.TimeoutExpired:
                    responder_rc = None
                    problems.append("raw-IP responder client did not exit after replying to the probe")
                responder_text = responder.text()
                if responder_rc == 0:
                    bp, bd = _rawip_driver_problems(
                        responder_text,
                        ("INTEROP PASS", f"RESULT udp_responder=ok self=10.9.0.3 replied={count}"),
                    )
                    problems += bp
                    details += bd
                elif responder_rc is not None:
                    problems.append(f"raw-IP responder client exited with rc={responder_rc}: {_tail_lines(responder_text, 2)}")
        problems += _gateway_log_problems(gw.text())
    finally:
        if responder is not None:
            responder.stop()
        if gw is not None:
            gw.stop()
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of([p for p in (gw, responder) if p is not None])
        if probe_text:
            detail += " || probe: " + _tail_lines(probe_text, 4)
        if responder_text:
            detail += " || responder: " + _tail_lines(responder_text, 4)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + f"; client_to_client=udp:{size}x{count}; tunnel=raw-ip; pq=post-quantum")


def run_vpn_upstream_tun_client_to_our_gateway(h: "Harness", sc: Scenario) -> None:
    """Pinned upstream tsubasa-tun -mode client in a Linux netns -> our serve gateway -> host UDP echo."""
    password = h.password(sc.name)
    echo = UdpEcho()  # bound to 0.0.0.0 so the gateway's inner address is reachable from the host
    procs: list[Proc] = []
    problems: list[str] = []
    details: list[str] = []
    gw: Proc | None = None
    client: Proc | None = None
    netns = Netns(h, "a", host_ip="10.250.0.1", ns_ip="10.250.0.2", host_alias="10.252.0.1/24")
    probe_target = "10.252.0.1"
    try:
        netns.setup()
        gw, port, state = _start_gateway(
            h, sc, password, listen_host="0.0.0.0", client_networks=["10.9.0.0/24"], local_addresses=["10.9.0.1"],
        )
        procs.append(gw)
        gp, gd = _await_gateway_ready(h, gw, state)
        problems += gp
        details += gd
        if not problems:
            client = h.start_proc(
                "upstream-tsubasa-tun-client",
                [
                    h.tool("tsubasa-tun"), "-mode", "client", "-server", f"10.250.0.1:{port}",
                    "-tun", _ifname("ac"), "-tun-addr", "10.9.0.2/24",
                    "-routes", f"10.9.0.1/32,{probe_target}/32", "-password", password, "-v",
                ],
            )
            procs.append(client)
            if not h.wait_for_log(client, "tunnel up", 25.0):
                problems.append("pinned upstream tsubasa-tun client did not log 'tunnel up' within 25s")
            else:
                time.sleep(0.5)
                payload = echo_payload(h.base_bytes)
                rc, out = h.netns_udp_probe(netns, probe_target, echo.port, payload, h.echo_timeout)
                if rc != 0:
                    problems.append(f"UDP echo probe inside netns alpha to {probe_target}:{echo.port} failed (rc={rc}): {_tail_lines(out, 2)}")
                elif echo.received == 0:
                    problems.append("UDP echo did not record any datagram from the upstream tun client")
                else:
                    details.append(f"udp_echo_bytes={len(payload)} host_echo_packets={echo.received}")
        problems += _gateway_log_problems(gw.text())
        if client is not None:
            for marker in parsing.missing_markers(client.text(), ("tunnel up",)):
                problems.append(f"missing {marker!r} in upstream tsubasa-tun client log")
    finally:
        for proc in procs:
            proc.stop()
        netns.teardown()
        echo.close()
    if problems:
        h.record(sc.name, "FAIL", "; ".join(problems + details) + " || logs: " + _tail_of(procs))
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; tunnel=raw-ip; upstream=tsubasa-tun client; pq=post-quantum")


def run_vpn_our_tun_client_to_upstream_tun_server(h: "Harness", sc: Scenario) -> None:
    """Our tun client in a Linux netns (resolv.conf isolated in a private mount namespace) -> pinned upstream tsubasa-tun server."""
    password = h.password(sc.name)
    echo = UdpEcho()
    procs: list[Proc] = []
    problems: list[str] = []
    details: list[str] = []
    our_tun: Proc | None = None
    upstream: Proc | None = None
    netns = Netns(h, "a", host_ip="10.250.0.1", ns_ip="10.250.0.2", default_route=True)
    try:
        netns.setup()
        sp = free_port("udp")
        upstream = h.start_proc(
            "upstream-tsubasa-tun-server",
            [
                h.tool("tsubasa-tun"), "-mode", "server", "-listen", f"0.0.0.0:{sp}",
                "-tun", _ifname("as"), "-tun-addr", "10.9.0.1/24", "-password", password, "-v",
            ],
        )
        procs.append(upstream)
        if not h.wait_for_log(upstream, "tsubasa-tun server [", 25.0):
            problems.append("pinned upstream tsubasa-tun server did not log its server readiness line within 25s")
        else:
            profile = client_profile("10.250.0.1", sp)
            profile_path = h.run_dir / f"{sc.name}--profile.json"
            profile_path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
            our_tun = h.our_tun_in_netns(
                netns, "our-tun-client", profile=profile_path, interface=_ifname("oa"),
                address="10.9.0.2", password=password, ipv6="off", run_seconds="90",
            )
            procs.append(our_tun)
            if not h.wait_for_log(our_tun, '"event":"ready"', 25.0):
                problems.append("our tun did not emit its --control JSON ready event within 25s")
            else:
                ready_problems, ready = tun_ready_problems(our_tun.text())
                problems += ready_problems
                if ready is not None:
                    details.append(
                        "tun_ready=" + json.dumps(
                            {k: ready.get(k) for k in ("l3", "backend", "transport", "postQuantum", "ipv6Status")},
                            separators=(",", ":"),
                        )
                    )
                if not h.wait_for_log(upstream, " up for ", 25.0):
                    problems.append("pinned upstream tsubasa-tun server did not log ' up for ' after our tun connected")
                if not problems:
                    time.sleep(0.5)
                    payload = echo_payload(h.base_bytes)
                    rc, out = h.netns_udp_probe(netns, "10.9.0.1", echo.port, payload, h.echo_timeout)
                    if rc != 0:
                        problems.append(f"UDP echo probe inside netns alpha to upstream tun server 10.9.0.1:{echo.port} failed (rc={rc}): {_tail_lines(out, 2)}")
                    elif echo.received == 0:
                        problems.append("UDP echo did not record any datagram through the upstream tun server")
                    else:
                        details.append(f"udp_echo_bytes={len(payload)} host_echo_packets={echo.received}")
                    problems += _legacy_problems("our tun log", our_tun.text())
    finally:
        for proc in procs:
            proc.stop()
        netns.teardown()
        echo.close()
    if upstream is not None:
        for marker in parsing.missing_markers(upstream.text(), (" up for ",)):
            problems.append(f"missing {marker!r} in upstream tsubasa-tun server log")
    if problems:
        h.record(sc.name, "FAIL", "; ".join(problems + details) + " || logs: " + _tail_of(procs))
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; tunnel=raw-ip; our=tun; upstream=tsubasa-tun server; pq=post-quantum")


def run_vpn_multi_client_upstream_to_our_gateway(h: "Harness", sc: Scenario) -> None:
    """Two pinned upstream tsubasa-tun clients in separate netns exchange UDP through our gateway hub."""
    password = h.password(sc.name)
    procs: list[Proc] = []
    problems: list[str] = []
    details: list[str] = []
    gw: Proc | None = None
    alpha: Proc | None = None
    beta: Proc | None = None
    responder: Proc | None = None
    net_a = Netns(h, "a", host_ip="10.250.0.1", ns_ip="10.250.0.2")
    net_b = Netns(h, "b", host_ip="10.251.0.1", ns_ip="10.251.0.2")
    echo_port = free_port("udp")
    try:
        net_a.setup()
        net_b.setup()
        gw, port, state = _start_gateway(
            h, sc, password, listen_host="0.0.0.0",
            client_networks=["10.9.0.0/24", "10.10.0.0/24"], local_addresses=["10.9.0.1"],
            client_to_client=True, max_sessions=8,
        )
        procs.append(gw)
        gp, gd = _await_gateway_ready(h, gw, state)
        problems += gp
        details += gd
        if not problems:
            alpha = h.start_proc(
                "upstream-tsubasa-tun-client-alpha",
                [
                    h.tool("tsubasa-tun"), "-mode", "client", "-server", f"10.250.0.1:{port}",
                    "-tun", _ifname("aa"), "-tun-addr", "10.9.0.2/24", "-routes", "10.10.0.3/32",
                    "-password", password, "-v",
                ],
            )
            beta = h.start_proc(
                "upstream-tsubasa-tun-client-beta",
                [
                    h.tool("tsubasa-tun"), "-mode", "client", "-server", f"10.251.0.1:{port}",
                    "-tun", _ifname("ba"), "-tun-addr", "10.10.0.3/24", "-routes", "10.9.0.2/32",
                    "-password", password, "-v",
                ],
            )
            procs.extend([alpha, beta])
            ok_a = h.wait_for_log(alpha, "tunnel up", 25.0)
            ok_b = h.wait_for_log(beta, "tunnel up", 25.0)
            if not ok_a:
                problems.append("pinned upstream tsubasa-tun client alpha did not log 'tunnel up' within 25s")
            if not ok_b:
                problems.append("pinned upstream tsubasa-tun client beta did not log 'tunnel up' within 25s")
            if ok_a and ok_b:
                responder = h.start_proc(
                    "netns-beta-udp-echo",
                    net_b.exec_command(
                        [
                            sys.executable, str(Path(__file__).resolve()), "--internal-udp-echo",
                            str(echo_port), str(h.echo_timeout + 10.0),
                        ]
                    ),
                    cwd=REPO_ROOT,
                )
                procs.append(responder)
                if not h.wait_for_log(responder, "ECHO READY", 10.0):
                    problems.append("UDP echo responder in netns beta did not become ready")
                else:
                    time.sleep(0.5)
                    payload = echo_payload(h.base_bytes)
                    rc, out = h.netns_udp_probe(net_a, "10.10.0.3", echo_port, payload, h.echo_timeout)
                    if rc != 0:
                        problems.append(f"cross-client UDP echo probe from netns alpha to beta (10.10.0.3:{echo_port}) failed (rc={rc}): {_tail_lines(out, 2)}")
                    else:
                        details.append(f"client_to_client_udp_echo_bytes={len(payload)}")
        problems += _gateway_log_problems(gw.text())
        for proc in (alpha, beta):
            if proc is not None:
                for marker in parsing.missing_markers(proc.text(), ("tunnel up",)):
                    problems.append(f"missing {marker!r} in {proc.label} log")
    finally:
        for proc in procs:
            proc.stop()
        net_b.teardown()
        net_a.teardown()
    if problems:
        h.record(sc.name, "FAIL", "; ".join(problems + details) + " || logs: " + _tail_of(procs))
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; clients=2; client_to_client=true; tunnel=raw-ip; pq=post-quantum")


# --------------------------------------------------------------------------- fake-TCP over IPv6 scenarios
# Our latest CLI exposes fake-TCP as a carrier of the streams relay (relay --carrier fake-tcp)
# and of the SOCKS5 streams client (socks5 --carrier fake-tcp). Both run over IPv6 loopback
# [::1] against the pinned upstream drivers using their -transport faketcp mode. These
# scenarios are gated by "faketcp-ipv6" (IPv6 loopback + raw-socket privilege); without it
# they SKIP truthfully. A host where the gate is open but the local carrier is not wired
# reports FAIL from the logs (missing local feature), never a pass.
# The KNOWN_LIMITATION at the time of writing: StreamRelayRuntime throws
# "fake-TCP is not yet wired into the latest relay host." for relay --carrier fake-tcp.


def run_faketcp_ipv6_streams_upstream_to_our_relay(h: "Harness", sc: Scenario) -> None:
    """Pinned upstream relay.Client with -transport faketcp over [::1] -> our relay --carrier fake-tcp."""
    password = h.password(sc.name)
    echo = TcpEcho()
    procs: list[Proc] = []
    problems: list[str] = []
    details: list[str] = []
    our: Proc | None = None
    driver_text = ""
    try:
        sp = free_port("tcp", "ipv6")
        our = h.our("streams-server-faketcp", "our-streams-relay-faketcp", listen=f"[::1]:{sp}", password=password)
        procs.append(our)
        if not h.wait_for_log(our, "ready", 30.0, casefold=True):
            problems.append("our fake-TCP streams relay did not log readiness within 30s")
        else:
            rc, driver_text, _ = h.run_logged(
                "upstream-stream-client-faketcp",
                [
                    h.tool("interop-stream-client"), "-server", f"[::1]:{sp}", "-transport", "faketcp",
                    "-password", password, "-target", f"127.0.0.1:{echo.port}",
                    "-size", str(h.stream_bytes), "-timeout", "60s",
                ],
                90.0,
            )
            if rc != 0:
                problems.append(f"upstream stream driver over fake-TCP exited with rc={rc}")
            dp, dd = _driver_problems(h, driver_text, False)
            problems += dp
            details += dd
            for marker in parsing.missing_markers(driver_text, UPSTREAM_CLIENT_MARKERS):
                problems.append(f"missing {marker!r} in upstream stream driver log")
        time.sleep(0.15)
    finally:
        for proc in procs:
            proc.stop()
        echo.close()
    our_log = our.text() if our is not None else ""
    if our_log:
        for marker in parsing.missing_markers(our_log, (OUR_HANDSHAKE_MARKER,)):
            problems.append(f"missing {marker!r} in our relay log")
        report = parsing.assess_caps(our_log, parsing.STREAMS_REQUIRED_CAPS, allow_advertised_without_negotiated=True)
        problems += report.problems
        if report.negotiated or report.advertised:
            details.append(report.summary())
        problems += _legacy_problems("our relay log", our_log)
        if not problems and f"accepted target=127.0.0.1:{echo.port}" not in our_log:
            problems.append(f"missing 'accepted target=127.0.0.1:{echo.port}' in our relay log")
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of(procs)
        if driver_text:
            detail += " || driver: " + _tail_lines(driver_text, 3)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; carrier=fake-tcp; address-family=ipv6; pq=post-quantum")


def run_faketcp_ipv6_streams_our_client_to_upstream_relay(h: "Harness", sc: Scenario) -> None:
    """Our socks5 --carrier fake-tcp over [::1] -> pinned upstream relay server driver with -transport faketcp."""
    password = h.password(sc.name)
    echo = TcpEcho()
    procs: list[Proc] = []
    problems: list[str] = []
    details: list[str] = []
    relay: Proc | None = None
    our: Proc | None = None
    exchange_error: str | None = None
    try:
        sp = free_port("tcp", "ipv6")
        relay = h.start_proc(
            "upstream-relay-server-driver-faketcp",
            [
                h.tool("interop-relay-server"), "-listen", f"[::1]:{sp}", "-transport", "faketcp",
                "-password", password, "-streams=true",
            ],
            cwd=h.work_dir,
        )
        procs.append(relay)
        if not h.wait_for_log(relay, "READY", 25.0):
            problems.append("upstream fake-TCP relay driver did not print READY within 25s")
        else:
            socks_port = free_port("tcp")
            our = h.our(
                "streams-client-faketcp", "our-socks5-client-faketcp",
                listen=f"127.0.0.1:{socks_port}", server=f"[::1]:{sp}", password=password,
            )
            procs.append(our)
            if not h.wait_tcp_listener(our, "127.0.0.1", socks_port, 30.0):
                problems.append(f"our SOCKS5 listener 127.0.0.1:{socks_port} did not become ready")
            else:
                try:
                    payload = stream_payload(h.stream_bytes)
                    socks5_tcp_echo_exchange("127.0.0.1", socks_port, "127.0.0.1", echo.port, payload, timeout=60.0)
                    details.append(f"socks5_tcp_echo_bytes={len(payload)}")
                except Exception as exc:  # noqa: BLE001
                    exchange_error = f"{type(exc).__name__}: {exc}"
                    problems.append(
                        f"SOCKS5 CONNECT exchange via our fake-TCP client failed: {exchange_error}"
                    )
        time.sleep(0.15)
    finally:
        for proc in procs:
            proc.stop()
        echo.close()
    our_log = our.text() if our is not None else ""
    relay_log = relay.text() if relay is not None else ""
    if our_log:
        for marker in parsing.missing_markers(our_log, (OUR_HANDSHAKE_MARKER,)):
            problems.append(f"missing {marker!r} in our client log")
        report = parsing.assess_caps(our_log, parsing.STREAMS_REQUIRED_CAPS)
        problems += report.problems
        if report.negotiated or report.advertised:
            details.append(report.summary())
        problems += _legacy_problems("our client log", our_log)
    if exchange_error is None and relay is not None and relay_log and not problems:
        for marker in parsing.missing_markers(relay_log, (" up for ",)):
            problems.append(f"missing {marker!r} in upstream relay driver log")
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of(procs)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; carrier=fake-tcp; address-family=ipv6; upstream=relay.Client streams=true; pq=post-quantum")


# --------------------------------------------------------------------------- negative scenario
def run_negative_streams_no_fallback(h: "Harness", sc: Scenario) -> None:
    """Our streams client against a real packet-only upstream server must fail closed.

    Expected (and required for PASS): our SOCKS5 client exits non-zero without opening its
    listener, its log shows the session negotiated PQ without CapStream and an explicit
    refusal, the pinned upstream server log shows the session came up in packet mode
    (PACKET MODE, NOT STREAMS), and no legacy TSMS/TSLV framing or fallback appears.
    A delivered/echoed TCP stream would be a fallback bug and fails the scenario.
    """
    password = h.password(sc.name)
    echo = TcpEcho()
    procs: list[Proc] = []
    problems: list[str] = []
    details: list[str] = []
    up: Proc | None = None
    our: Proc | None = None
    sp = free_port("udp")
    socks_port = free_port("tcp")
    try:
        try:
            up = h.start_proc(
                "upstream-tsubasa-server",
                [
                    h.tool("tsubasa-server"), "-listen", f"127.0.0.1:{sp}",
                    "-upstream", f"127.0.0.1:{echo.port}", "-password", password, "-v",
                ],
            )
            procs.append(up)
            time.sleep(0.6)
            our = h.our(
                "streams-client", "our-socks5-client",
                listen=f"127.0.0.1:{socks_port}", server=f"127.0.0.1:{sp}", password=password,
            )
            procs.append(our)
            deadline = time.monotonic() + 25.0
            exited = False
            listening = False
            while time.monotonic() < deadline:
                if our.popen.poll() is not None:
                    exited = True
                    break
                try:
                    with socket.create_connection(("127.0.0.1", socks_port), timeout=0.2):
                        listening = True
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            if listening:
                problems.append("our streams client opened the SOCKS5 listener against a packet-only upstream server")
                try:
                    socks5_tcp_echo_exchange(
                        "127.0.0.1", socks_port, "127.0.0.1", echo.port, stream_payload(2048), timeout=6.0
                    )
                    problems.append(
                        "our streams client delivered and echoed stream data against a packet-only upstream "
                        "server (fallback or wrong mode)"
                    )
                except Exception as exc:  # noqa: BLE001 - a listener that refuses is still not a clean fail-closed startup
                    details.append(f"socks5_exchange_failed={type(exc).__name__}: {exc}")
            elif not exited:
                problems.append("our streams client neither exited nor opened the SOCKS5 listener within 25s")
            time.sleep(0.4)
        except cli_contract.CliContractError as exc:
            problems.append(f"blocked: {exc}")
    finally:
        for proc in procs:
            proc.stop()
        echo.close()

    up_log = up.text() if up is not None else ""
    our_log = our.text() if our is not None else ""
    if up is not None:
        if " up for " not in up_log:
            problems.append("negative control not established: upstream tsubasa-server never logged a session (' up for ')")
        if PACKET_ONLY_UPSTREAM_MARKER not in up_log:
            problems.append("negative control not established: upstream log lacks 'PACKET MODE, NOT STREAMS'")
    if our is not None:
        rc = our.popen.returncode
        if rc == 0:
            problems.append("our streams client exited 0 even though the upstream server offers no stream capability")
        elif rc is None:
            problems.append("our streams client was still running after the negative attempt")
        else:
            details.append(f"client_exit={rc} (fail-closed)")
        problems += _legacy_problems("our client log", our_log)
        report = parsing.assess_caps(our_log, parsing.CAP_PQ, require_evidence=False)
        problems += report.problems
        # The latest client refuses inside RelayStreamClient.StartAsync before its established
        # log line, so the negotiated mask appears as "negotiated=0x8001" in the fatal message
        # (a caps=0x... line is accepted too if the client version logs one first).
        negotiated_values = parsing.parse_negotiated_masks(our_log)
        if any(value & parsing.CAP_STREAM for value in negotiated_values):
            problems.append("negotiated caps include CapStream against a packet-only upstream server")
        if not negotiated_values:
            problems.append("negative evidence missing: our client log has no negotiated=0x... or caps=0x... line")
        else:
            for value in negotiated_values:
                problems.extend(
                    f"negative negotiated caps 0x{value:x}: {problem}"
                    for problem in parsing.check_mask(value, parsing.CAP_PQ)
                )
            details.append("negotiated=" + ",".join(f"0x{value:x}" for value in negotiated_values))
        if not re.search(r"did not negotiate", our_log, re.IGNORECASE):
            problems.append("our client log lacks the explicit 'did not negotiate' refusal")
        else:
            refusal = next(line.strip() for line in our_log.splitlines() if "did not negotiate" in line.lower())
            details.append("refusal=" + refusal[:240])
    details.append("upstream=packet-only (Streams=false)")
    if problems:
        detail = "; ".join(problems + details) + " || logs: " + _tail_of(procs)
        h.record(sc.name, "FAIL", detail)
    else:
        h.record(sc.name, "PASS", "; ".join(details) + "; fallback=absent")


# --------------------------------------------------------------------------- registry
SCENARIOS: list[Scenario] = [
    Scenario(
        "streams-driver-tcp-upstream-to-our-server",
        "Pinned upstream relay.Client OpenStream (generated Go driver, real upstream module) -> our streams relay",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp"},
    ),
    Scenario(
        "streams-driver-udp-upstream-to-our-server",
        "Pinned upstream relay.Client OpenUDP (generated Go driver) -> our streams relay: UDP datagram echo",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "udp"},
    ),
    Scenario(
        "streams-yamabiko-tcp-upstream-to-our-server",
        "Pinned yamabiko SOCKS5 CONNECT over Cap312 streams -> our streams relay -> TCP echo",
        roles=("streams-server",), tools=("yamabiko",), run=run_streams_yamabiko_upstream_to_our_server,
        params={"mode": "tcp"},
    ),
    Scenario(
        "streams-yamabiko-udp-upstream-to-our-server",
        "Pinned yamabiko SOCKS5 UDP ASSOCIATE over CapDatagram streams -> our streams relay -> UDP echo",
        roles=("streams-server",), tools=("yamabiko",), run=run_streams_yamabiko_upstream_to_our_server,
        params={"mode": "udp"},
    ),
    Scenario(
        "streams-our-client-tcp-to-upstream-server",
        "Our SOCKS5 streams client -> pinned upstream relay server (streams=true) TCP target through generated driver",
        roles=("streams-client",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp"},
    ),
    Scenario(
        "streams-our-client-udp-to-upstream-server",
        "Our SOCKS5 streams client -> pinned upstream relay server (streams=true) UDP target through generated driver",
        roles=("streams-client",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "udp"},
    ),
    Scenario(
        "streams-obfs-driver-tcp-upstream-to-our-server",
        "Pinned upstream client with ObfsPrefix=none (random prefix) TCP streams -> our auto-detecting relay",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp", "obfs_prefix": "none"},
    ),
    Scenario(
        "streams-obfs-driver-udp-upstream-to-our-server",
        "Pinned upstream client with ObfsPrefix=none (random prefix) UDP datagrams -> our auto-detecting relay",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "udp", "obfs_prefix": "none"},
    ),
    Scenario(
        "streams-obfs-tls-driver-tcp-upstream-to-our-server",
        "Pinned upstream client with ObfsPrefix=tls TCP streams -> our auto-detecting relay",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp", "obfs_prefix": "tls"},
    ),
    Scenario(
        "streams-obfs-tls-driver-udp-upstream-to-our-server",
        "Pinned upstream client with ObfsPrefix=tls UDP datagrams -> our auto-detecting relay",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "udp", "obfs_prefix": "tls"},
    ),
    Scenario(
        "streams-obfs-our-client-tcp-to-upstream-server",
        "Our SOCKS5 client --obfs (default random prefix) TCP streams -> pinned upstream relay auto-detection",
        roles=("streams-client-obfs",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp", "obfs": "random"},
    ),
    Scenario(
        "streams-obfs-our-client-udp-to-upstream-server",
        "Our SOCKS5 client --obfs (default random prefix) UDP datagrams -> pinned upstream relay auto-detection",
        roles=("streams-client-obfs",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "udp", "obfs": "random"},
    ),
    Scenario(
        "streams-obfs-tls-our-client-tcp-to-upstream-server",
        "Our SOCKS5 client --obfs --obfs-prefix tls TCP streams -> pinned upstream relay auto-detection",
        roles=("streams-client-obfs-tls",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp", "obfs": "tls"},
    ),
    Scenario(
        "streams-obfs-tls-our-client-udp-to-upstream-server",
        "Our SOCKS5 client --obfs --obfs-prefix tls UDP datagrams -> pinned upstream relay auto-detection",
        roles=("streams-client-obfs-tls",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "udp", "obfs": "tls"},
    ),
    Scenario(
        "streams-look-driver-tcp-upstream-to-our-server",
        "Pinned upstream client under QUIC Look (LookName=example.com) TCP streams -> our look relay",
        roles=("streams-server-look",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp", "look": "quic"},
    ),
    Scenario(
        "streams-look-driver-udp-upstream-to-our-server",
        "Pinned upstream client under QUIC Look UDP datagrams -> our look relay",
        roles=("streams-server-look",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "udp", "look": "quic"},
    ),
    Scenario(
        "streams-look-our-client-tcp-to-upstream-server",
        "Our SOCKS5 client --look quic --look-name example.com TCP streams -> pinned upstream relay",
        roles=("streams-client-look",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp", "look": "quic"},
    ),
    Scenario(
        "streams-look-our-client-udp-to-upstream-server",
        "Our SOCKS5 client --look quic --look-name example.com UDP datagrams -> pinned upstream relay",
        roles=("streams-client-look",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "udp", "look": "quic"},
    ),
    Scenario(
        "streams-look-rest-driver-upstream-to-our-server",
        "Pinned upstream Look client offers CapBack, idles 32s, then resumes a TCP stream via Back through our relay",
        roles=("streams-server-look",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp", "look": "quic", "rests": True, "idle": 32.0},
    ),
    Scenario(
        "streams-look-rest-our-client-to-upstream-server",
        "Our Look client (CapBack) idles 32s after a TCP echo, then resumes a second TCP echo through the upstream relay",
        roles=("streams-client-look",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp", "look": "quic", "rests": True, "idle": 32.0},
    ),
    Scenario(
        "streams-multipath-driver-upstream-to-our-server",
        "Pinned upstream client Config.Paths=3: active path and traffic evidence from relay.Client.Paths() through our relay",
        roles=("streams-server",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp", "paths": 3},
    ),
    Scenario(
        "streams-multipath-driver-look-upstream-to-our-server",
        "Pinned upstream Look client Config.Paths=3: active path and traffic evidence through our look relay",
        roles=("streams-server-look",), tools=("interop-stream-client",), run=run_streams_driver_upstream_to_our_server,
        params={"mode": "tcp", "look": "quic", "paths": 3},
    ),
    Scenario(
        "streams-multipath-our-client-to-upstream-server",
        "Our SOCKS5 client --paths 3 plain UDP multipath: upstream relay path log proves three open paths and active traffic",
        roles=("streams-client-paths",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp", "paths": 3},
    ),
    Scenario(
        "streams-multipath-look-our-client-to-upstream-server",
        "Our SOCKS5 client --look quic --paths 3: upstream relay path log proves three open paths and active traffic",
        roles=("streams-client-look-paths",), tools=("interop-relay-server",), run=run_streams_our_client_to_upstream_server,
        params={"mode": "tcp", "look": "quic", "paths": 3},
    ),
    Scenario(
        "faketcp-ipv6-streams-upstream-to-our-relay",
        "Pinned upstream relay.Client -transport faketcp over [::1] -> our relay --carrier fake-tcp (privilege-gated)",
        roles=("streams-server-faketcp",), tools=("interop-stream-client",), gates=("faketcp-ipv6",),
        run=run_faketcp_ipv6_streams_upstream_to_our_relay,
    ),
    Scenario(
        "faketcp-ipv6-streams-our-client-to-upstream-relay",
        "Our socks5 --carrier fake-tcp over [::1] -> pinned upstream relay driver -transport faketcp (privilege-gated)",
        roles=("streams-client-faketcp",), tools=("interop-relay-server",), gates=("faketcp-ipv6",),
        run=run_faketcp_ipv6_streams_our_client_to_upstream_relay,
    ),
    Scenario(
        "vpn-rawip-driver-icmpv4-to-our-gateway",
        "Pinned upstream relay.NewPacketClient raw-IP driver -> our serve gateway: ICMPv4 echo to the gateway's local address",
        roles=("vpn-gateway",), tools=("interop-rawip-client",), run=run_vpn_rawip_icmpv4_to_our_gateway,
    ),
    Scenario(
        "vpn-rawip-driver-icmpv6-to-our-gateway",
        "Pinned upstream relay.NewPacketClient raw-IP driver (IPv6 inner) -> our serve gateway: ICMPv6 echo to the local address",
        roles=("vpn-gateway",), tools=("interop-rawip-client",), run=run_vpn_rawip_icmpv6_to_our_gateway,
    ),
    Scenario(
        "vpn-rawip-driver-udp-to-our-gateway",
        "Pinned upstream raw-IP driver -> our serve gateway -> UDP echo on a non-loopback host address",
        roles=("vpn-gateway",), tools=("interop-rawip-client",), gates=("host-ipv4",),
        run=run_vpn_rawip_udp_to_our_gateway,
    ),
    Scenario(
        "vpn-rawip-driver-two-clients-to-our-gateway",
        "Two pinned upstream raw-IP clients exchange UDP through our serve gateway's clientToClient hub",
        roles=("vpn-gateway",), tools=("interop-rawip-client",), run=run_vpn_rawip_two_clients_to_our_gateway,
    ),
    Scenario(
        "vpn-upstream-tun-client-to-our-gateway",
        "Pinned upstream tsubasa-tun -mode client (in a Linux netns) raw-IP VPN -> our serve gateway -> UDP echo",
        roles=("vpn-gateway",), tools=("tsubasa-tun",), gates=("vpn-netns",), run=run_vpn_upstream_tun_client_to_our_gateway,
    ),
    Scenario(
        "vpn-our-tun-client-to-upstream-tun-server",
        "Our tun client (in a Linux netns, private resolv.conf mount) -> pinned upstream tsubasa-tun -mode server raw-IP VPN -> UDP echo",
        roles=("vpn-client",), tools=("tsubasa-tun",), gates=("vpn-tun-netns",), run=run_vpn_our_tun_client_to_upstream_tun_server,
    ),
    Scenario(
        "vpn-multi-client-upstream-to-our-gateway",
        "Two pinned upstream tsubasa-tun clients (netns alpha/beta) exchange UDP through our serve gateway hub",
        roles=("vpn-gateway",), tools=("tsubasa-tun",), gates=("vpn-netns",), run=run_vpn_multi_client_upstream_to_our_gateway,
    ),
    Scenario(
        "negative-streams-client-against-packet-only-upstream",
        "Our streams client against real packet-only tsubasa-server: must fail closed without legacy fallback",
        roles=("streams-client",), tools=("tsubasa-server",), run=run_negative_streams_no_fallback,
    ),
]
SCENARIO_BY_NAME: dict[str, Scenario] = {scenario.name: scenario for scenario in SCENARIOS}


# --------------------------------------------------------------------------- harness
class Harness:
    def __init__(self, args: argparse.Namespace, selected: list[Scenario]) -> None:
        self.args = args
        self.allow_provisional = bool(args.try_provisional)
        self.dotnet = str(args.dotnet)
        self.go = str(args.go)
        self.upstream = Path(args.upstream).resolve()
        self.yamabiko = Path(args.yamabiko).resolve()
        self.work_dir = Path(args.work_dir).resolve()
        self.log_dir = Path(args.log_dir).resolve()
        self.echo_timeout = float(args.echo_timeout)
        self.stream_bytes = int(args.stream_bytes)
        self.datagram_bytes = int(args.datagram_bytes)
        self.datagram_count = int(args.datagram_count)
        self.base_bytes = int(args.base_bytes)
        self.cli_dll = REPO_ROOT / CLI_DLL_RELATIVE
        self.ip = shutil.which("ip") or "ip"
        self.run_token = secrets.token_hex(4)
        started = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.run_dir = self.log_dir / f"interop-{started}-{os.getpid()}"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.results: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.pins: dict[str, dict[str, Any]] = {}
        self.env = os.environ.copy()
        self.env["GOWORK"] = "off"
        self.env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
        self.env["DOTNET_NOLOGO"] = "1"
        self._help_cache: dict[str, tuple[int, str]] = {}
        self._active: list[Proc] = []
        self.current = ""

        needed = {tool for scenario in selected for tool in scenario.tools}
        self._need_upstream = any(
            tool.startswith("tsubasa-") or tool in drivers.DRIVER_SOURCES for tool in needed
        )
        self._need_yamabiko = "yamabiko" in needed
        if self._need_upstream:
            self._check_checkout(
                "tsubasa", self.upstream, PINNED_TSUBASA,
                allow_other=bool(args.allow_other_upstream), allow_modified=bool(args.allow_modified_upstream),
            )
        if self._need_yamabiko:
            self._check_checkout(
                "yamabiko", self.yamabiko, PINNED_YAMABIKO,
                allow_other=bool(args.allow_other_yamabiko), allow_modified=bool(args.allow_modified_yamabiko),
            )

    # ---- checkouts / builds -------------------------------------------------
    def _git(self, path: Path, *git_args: str) -> subprocess.CompletedProcess:
        git = shutil.which("git") or "git"
        return subprocess.run(
            [git, "-C", str(path), *git_args], capture_output=True, text=True, timeout=60, env=self.env
        )

    def _check_checkout(
        self, label: str, path: Path, pin: str, *, allow_other: bool, allow_modified: bool
    ) -> None:
        if not path.is_dir():
            flag = "--upstream" if label == "tsubasa" else "--yamabiko"
            raise HarnessError(
                f"{label} checkout not found at {path}; pass {flag} PATH pointing at a checkout of commit {pin}"
            )
        head = self._git(path, "rev-parse", "HEAD")
        if head.returncode != 0:
            raise HarnessError(f"{label} checkout {path} is not a git checkout: {head.stderr.strip()}")
        actual = head.stdout.strip()
        dirty = self._git(path, "status", "--porcelain").stdout.strip()
        if actual != pin and not allow_other:
            flag = "--allow-other-upstream" if label == "tsubasa" else "--allow-other-yamabiko"
            raise HarnessError(
                f"{label} checkout {path} is at {actual}, expected pinned {pin}; "
                f"use the pinned checkout (experiments only: {flag})"
            )
        if dirty and not allow_modified:
            flag = "--allow-modified-upstream" if label == "tsubasa" else "--allow-modified-yamabiko"
            raise HarnessError(
                f"{label} checkout {path} has uncommitted changes ({dirty.splitlines()[0]}); "
                f"refusing to build from a modified checkout (experiments only: {flag})"
            )
        self.pins[label] = {"path": str(path), "head": actual, "expected": pin, "dirty": bool(dirty)}
        if actual != pin:
            self.notes.append(f"{label} checkout at {actual} differs from pinned {pin} (explicit override)")
        if dirty:
            self.notes.append(f"{label} checkout is dirty (explicit override)")

    def _run_build(self, cmd: list[str], cwd: Path) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=900, env=self.env
            )
            return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
        except FileNotFoundError as exc:
            return 127, f"executable not found: {exc}"
        except subprocess.TimeoutExpired as exc:
            return 124, f"build timed out: {exc}"

    def tool(self, name: str) -> str:
        return str(self.work_dir / "bin" / (name + EXE_SUFFIX))

    def build(self, selected: list[Scenario]) -> None:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        (self.work_dir / "bin").mkdir(exist_ok=True)
        build_log = self.run_dir / "build.log"
        entries: list[str] = []

        def step(cmd: list[str], cwd: Path, what: str) -> None:
            rc, out = self._run_build(cmd, cwd)
            entries.append(f"$ {' '.join(cmd)}\n{out}\n[rc={rc}]\n")
            if rc != 0:
                try:
                    build_log.write_text("\n".join(entries), encoding="utf-8")
                except OSError:
                    pass
                raise HarnessError(
                    f"{what} failed (rc={rc}); see {build_log}: {_tail_lines(out, 4)}"
                )

        step(
            [self.dotnet, "build", str(REPO_ROOT / CLI_CSPROJ_RELATIVE), "-c", "Release", "-v", "minimal", "-nologo"],
            REPO_ROOT, "our CLI build (dotnet build src/TsubasaSharp.Cli -c Release)",
        )
        if not self.cli_dll.exists():
            raise HarnessError(
                f"our CLI build reported success but {self.cli_dll} is missing"
            )

        needed = sorted({tool_name for scenario in selected for tool_name in scenario.tools})
        for tool_name in needed:
            out_bin = self.tool(tool_name)
            if tool_name.startswith("tsubasa-"):
                step(
                    [self.go, "build", "-o", out_bin, f"./cmd/{tool_name}"],
                    self.upstream, f"pinned upstream {tool_name} build",
                )
            elif tool_name == "yamabiko":
                step(
                    [self.go, "build", "-o", out_bin, "./cmd/yamabiko"],
                    self.yamabiko, "pinned yamabiko build",
                )
            elif tool_name in drivers.DRIVER_SOURCES:
                driver_dir = self.work_dir / "drivers" / tool_name
                driver_dir.mkdir(parents=True, exist_ok=True)
                main_go = driver_dir / "main.go"
                source = drivers.DRIVER_SOURCES[tool_name]
                if not main_go.exists() or main_go.read_text(encoding="utf-8") != source:
                    main_go.write_text(source, encoding="utf-8")
                go_mod = driver_dir / "go.mod"
                go_mod_text = drivers.go_mod(str(self.upstream))
                if not go_mod.exists() or go_mod.read_text(encoding="utf-8") != go_mod_text:
                    go_mod.write_text(go_mod_text, encoding="utf-8")
                step([self.go, "mod", "tidy"], driver_dir, f"go mod tidy for generated driver {tool_name}")
                step([self.go, "build", "-o", out_bin, "."], driver_dir, f"generated driver {tool_name} build")
            else:
                raise HarnessError(f"unknown tool {tool_name!r} in scenario definition")
        try:
            build_log.write_text("\n".join(entries), encoding="utf-8")
        except OSError:
            pass

    def require_artifacts(self, selected: list[Scenario]) -> None:
        missing: list[str] = []
        if not self.cli_dll.exists():
            missing.append(str(self.cli_dll))
        needed = sorted({tool_name for scenario in selected for tool_name in scenario.tools})
        for tool_name in needed:
            path = Path(self.tool(tool_name))
            if not path.exists():
                missing.append(str(path))
        if missing:
            raise HarnessError(
                "--no-build was given but required artifacts are missing: " + ", ".join(missing)
                + " (run once without --no-build)"
            )

    # ---- processes / logs ---------------------------------------------------
    def password(self, name: str) -> str:
        return "interop-" + secrets.token_hex(12)

    def start_proc(self, label: str, args: list[Any], cwd: str | Path | None = None) -> Proc:
        path = self.run_dir / f"{self.current}--{label}.log"
        fh = open(path, "wb")
        cmd = [str(arg) for arg in args]
        try:
            popen = subprocess.Popen(
                cmd, cwd=str(cwd or self.work_dir), stdin=subprocess.DEVNULL, stdout=fh,
                stderr=subprocess.STDOUT, env=self.env,
            )
        except OSError as exc:
            fh.write(f"[harness] failed to start: {exc}\n".encode())
            fh.close()
            raise HarnessError(f"failed to start {label}: {exc}") from exc
        proc = Proc(label, cmd, path, fh, popen)
        self._active.append(proc)
        return proc

    def run_logged(self, label: str, args: list[Any], timeout: float, cwd: str | Path | None = None) -> tuple[int, str, Path]:
        path = self.run_dir / f"{self.current}--{label}.log"
        cmd = [str(arg) for arg in args]
        with open(path, "wb") as fh:
            try:
                proc = subprocess.run(
                    cmd, cwd=str(cwd or self.work_dir), stdin=subprocess.DEVNULL, stdout=fh,
                    stderr=subprocess.STDOUT, timeout=timeout, env=self.env,
                )
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                rc = 124
                fh.write(f"\n[harness] command timed out after {timeout}s\n".encode())
            except FileNotFoundError as exc:
                rc = 127
                fh.write(f"\n[harness] executable not found: {exc}\n".encode())
        text = path.read_text(encoding="utf-8", errors="replace")
        return rc, text, path

    def our(self, role: str, label: str, cwd: str | Path | None = None, **values: str) -> Proc:
        argv = cli_contract.argv_for(role, allow_provisional=self.allow_provisional, **values)
        return self.start_proc(label, [self.dotnet, str(self.cli_dll), *argv], cwd=cwd or REPO_ROOT)

    def our_tun_in_netns(
        self, ns: Netns, label: str, *, profile: str | Path, interface: str, address: str,
        password: str, ipv6: str = "off", run_seconds: str = "90",
    ) -> Proc:
        """Start our tun role inside ns; resolvconf backend writes a private bind-mounted /etc/resolv.conf."""
        argv = cli_contract.argv_for(
            "vpn-client", allow_provisional=self.allow_provisional, profile=str(profile), password=password,
            interface=interface, address=address, ipv6=ipv6, run_seconds=str(run_seconds),
        )
        resolv_conf = self.run_dir / f"{self.current}--resolv.conf"
        resolv_conf.write_text("nameserver 1.1.1.1\n", encoding="utf-8")
        script = (
            'target=$(readlink -f /etc/resolv.conf 2>/dev/null || echo /etc/resolv.conf); '
            'mount --bind "$1" "$target" || exit 97; shift; exec "$@"'
        )
        command = [
            "unshare", "--mount", "sh", "-c", script, "sh", str(resolv_conf),
            self.dotnet, str(self.cli_dll), *argv,
        ]
        return self.start_proc(label, ns.exec_command(command), cwd=REPO_ROOT)

    def wait_for_log(self, proc: Proc, needle: str, timeout: float, casefold: bool = False) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = proc.text()
            if (needle.lower() in text.lower()) if casefold else (needle in text):
                return True
            if not proc.alive():
                return False
            time.sleep(0.1)
        return False

    def wait_tcp_listener(self, proc: Proc, host: str, port: int, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((host, port), timeout=0.3):
                    return True
            except OSError:
                pass
            if not proc.alive():
                return False
            time.sleep(0.1)
        return False

    def write_yamabiko_config(self, sc_name: str, password: str, exit_port: int, socks_port: int) -> Path:
        path = self.run_dir / f"{sc_name}--yamabiko.toml"
        lines = [
            f'password = {json.dumps(password)}',
            f'exits = ["main=127.0.0.1:{exit_port}"]',
            f'socks-listen = "127.0.0.1:{socks_port}"',
            "verbose = true",
            "",
            "[streams]",
            "tcp = true",
            "udp = true",
            "",
        ]
        path.write_text("\n".join(lines), encoding="utf-8")
        return path

    def netns_udp_probe(self, ns: Netns, target: str, port: int, payload: bytes, timeout: float) -> tuple[int, str]:
        cmd = ns.exec_command(
            [
                sys.executable, str(Path(__file__).resolve()), "--internal-udp-probe",
                target, str(port), str(timeout), payload.hex(),
            ]
        )
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 25.0, env=self.env)
            return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired:
            return 124, f"probe timed out after {timeout + 25.0:.0f}s"
        except OSError as exc:
            return 127, f"failed to start probe in netns: {exc}"

    def _get_help(self, command: str) -> tuple[int, str]:
        if command not in self._help_cache:
            if not self.cli_dll.exists():
                raise HarnessError(f"our CLI dll not found at {self.cli_dll}; run without --no-build")
            try:
                proc = subprocess.run(
                    [self.dotnet, str(self.cli_dll), command, "--help"],
                    capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT), env=self.env,
                )
                self._help_cache[command] = (proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or ""))
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._help_cache[command] = (127, f"failed to run help: {exc}")
        return self._help_cache[command]

    # ---- results / execution ------------------------------------------------
    def record(self, name: str, status: str, detail: str, seconds: float = 0.0) -> None:
        self.results.append(
            {"name": name, "status": status, "detail": detail, "seconds": round(seconds, 2)}
        )

    def run_scenario(self, scenario: Scenario) -> None:
        started = time.monotonic()
        self.current = scenario.name
        self._active = []
        try:
            blockers = cli_contract.role_blockers(scenario.roles, allow_provisional=self.allow_provisional)
            if blockers:
                self.record(scenario.name, "FAIL", "blocked: " + " | ".join(blockers), time.monotonic() - started)
                return
            for role in scenario.roles:
                spec = cli_contract.ROLES[role]
                rc, help_text = self._get_help(spec.command)
                if rc != 0:
                    self.record(
                        scenario.name, "FAIL",
                        f"our CLI command '{spec.command} --help' failed with rc={rc}: {_tail_lines(help_text, 2)}",
                        time.monotonic() - started,
                    )
                    return
                unlisted = cli_contract.unlisted_options(role, help_text)
                if unlisted:
                    self.record(
                        scenario.name, "FAIL",
                        f"our CLI '{spec.command} --help' does not list {', '.join(unlisted)} required by "
                        f"cli_contract role '{role}' ({spec.status.value}); the argv in cli_contract.py does not "
                        "match the current parser; no scenario process was run",
                        time.monotonic() - started,
                    )
                    return
            for gate in scenario.gates:
                check = GATES.get(gate)
                if check is None:
                    raise HarnessError(f"unknown gate {gate!r} in scenario {scenario.name}")
                ok, why = check()
                if not ok:
                    self.record(
                        scenario.name, "SKIP",
                        f"environment gate '{gate}': {why} (our-side role(s): "
                        + ", ".join(f"{r}={cli_contract.ROLES[r].status.value}" for r in scenario.roles) + ")",
                        time.monotonic() - started,
                    )
                    return
            assert scenario.run is not None
            scenario.run(self, scenario)
            if not self.results or self.results[-1]["name"] != scenario.name:
                self.record(
                    scenario.name, "FAIL",
                    "internal harness error: scenario returned without recording a result",
                    time.monotonic() - started,
                )
            else:
                self.results[-1]["seconds"] = round(time.monotonic() - started, 2)
        except cli_contract.CliContractError as exc:
            self.record(scenario.name, "FAIL", f"blocked: {exc}", time.monotonic() - started)
        except HarnessError as exc:
            self.record(scenario.name, "FAIL", f"harness setup error: {exc}", time.monotonic() - started)
        except Exception as exc:  # noqa: BLE001 - one scenario must not take the run down
            tb = traceback.format_exc()
            path = self.run_dir / f"{scenario.name}--exception.txt"
            try:
                path.write_text(tb, encoding="utf-8")
            except OSError:
                pass
            self.record(
                scenario.name, "FAIL",
                f"harness exception: {type(exc).__name__}: {exc} (traceback: {path.name})",
                time.monotonic() - started,
            )
        finally:
            for proc in self._active:
                try:
                    proc.stop()
                except Exception:
                    pass
            self._active = []

    def counts(self) -> dict[str, int]:
        counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
        for result in self.results:
            counts[result["status"]] = counts.get(result["status"], 0) + 1
        return counts

    def summary_text(self) -> str:
        lines = [
            "latest-only upstream interop (real pinned upstream binaries vs our CLI)",
            f"run_dir: {self.run_dir}",
            "pins:",
        ]
        for label, info in self.pins.items():
            lines.append(
                f"  {label}: {info['path']} @ {info['head']} (expected {info['expected']}, dirty={info['dirty']})"
            )
        for note in self.notes:
            lines.append(f"note: {note}")
        lines.append("")
        for result in self.results:
            lines.append(f"{result['status']:4s} {result['name']} ({result['seconds']:.1f}s)")
            lines.append(f"     {result['detail']}")
        counts = self.counts()
        lines.append("")
        lines.append(
            f"total={len(self.results)} pass={counts['PASS']} fail={counts['FAIL']} skip={counts['SKIP']} "
            f"strict={'yes' if self.args.strict else 'no'}"
        )
        lines.append("logs: " + str(self.run_dir))
        return "\n".join(lines) + "\n"

    def results_document(self) -> dict[str, Any]:
        return {
            "run_dir": str(self.run_dir),
            "pins": self.pins,
            "notes": self.notes,
            "counts": self.counts(),
            "results": self.results,
            "provisional_attempted": self.allow_provisional,
        }

    def exit_code(self, strict: bool) -> int:
        counts = self.counts()
        if counts["FAIL"] > 0:
            return 1
        if strict and counts["SKIP"] > 0:
            return 1
        return 0

    def run_all(self, selected: list[Scenario]) -> None:
        total = len(selected)
        for index, scenario in enumerate(selected, 1):
            print(f"[{index}/{total}] {scenario.name} ... ", end="", flush=True)
            self.run_scenario(scenario)
            last = self.results[-1]
            print(f"{last['status']} ({last['seconds']:.1f}s)")
        text = self.summary_text()
        (self.run_dir / "summary.txt").write_text(text, encoding="utf-8")
        (self.run_dir / "results.json").write_text(
            json.dumps(self.results_document(), indent=2), encoding="utf-8"
        )
        print("")
        print(text)


# --------------------------------------------------------------------------- CLI
def _default_shared_tmp() -> Path:
    if REPO_ROOT.parent.name == "worktrees" and REPO_ROOT.parent.parent.name == "tmp":
        return REPO_ROOT.parent.parent
    return Path(tempfile.gettempdir()) / "tsubasa-interop-tmp"


def default_upstream_path() -> Path:
    return _default_shared_tmp() / "upstream-research" / "tsubasa"


def default_yamabiko_path() -> Path:
    return _default_shared_tmp() / "upstream-research" / "yamabiko"


def default_work_dir() -> Path:
    return _default_shared_tmp() / "interop-latest-work"


def default_log_dir() -> Path:
    return _default_shared_tmp() / "interop-latest-logs"


def default_dotnet() -> str:
    found = shutil.which("dotnet")
    if found:
        return found
    candidates = [
        Path.home() / ".dotnet" / f"dotnet{EXE_SUFFIX}",
        Path("/usr/share/dotnet/dotnet"),
        Path("/usr/local/share/dotnet/dotnet"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return "dotnet"


def default_go() -> str:
    found = shutil.which("go")
    if found:
        return found
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    candidates = [
        Path(local) / "Temp" / "tsubasa-gvisor-go" / "go" / "bin" / f"go{EXE_SUFFIX}",
        Path.home() / "scoop" / "shims" / "go.exe",
        Path("/usr/local/go/bin/go"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return "go"


def select_scenarios(names: list[str]) -> list[Scenario]:
    if not names:
        return list(SCENARIOS)
    selected: list[Scenario] = []
    seen: set[str] = set()
    for name in names:
        scenario = SCENARIO_BY_NAME.get(name)
        if scenario is None:
            raise HarnessError(f"unknown scenario {name!r}; use --list")
        if scenario.name not in seen:
            seen.add(scenario.name)
            selected.append(scenario)
    return selected


def print_scenario_list() -> None:
    for scenario in SCENARIOS:
        print(scenario.name)
        print(
            f"    roles={','.join(scenario.roles) or '-'} tools={','.join(scenario.tools) or '-'} "
            f"gates={','.join(scenario.gates) or '-'}"
        )
        print(f"    {scenario.summary}")


def print_role_list() -> None:
    print("our-side CLI adapter table (cli_contract.py) -- status: supported | awaiting-contract | missing")
    for row in cli_contract.table_rows():
        argv = " ".join(row["argv"]) if row["argv"] else "(no argv)"
        print(f"{row['role']:16s} {row['status']:17s} {argv}")
        if row["reason"]:
            print(f"    {row['reason']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Latest-only upstream compatibility evidence harness (real pinned upstream binaries vs Tsubasa-Sharp CLI).",
        epilog=(
            "Result rules: a missing local feature or an unfinished CLI contract is a FAIL, never a SKIP. "
            "Privilege/platform gates only SKIP scenarios whose our-side role is considered available. "
            "Exit codes: 0 = no FAIL, 1 = at least one FAIL (or any SKIP with --strict), 2 = harness/setup error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--upstream", default=str(default_upstream_path()), help="pinned AFK-in-RL/tsubasa checkout (read-only; built into the work dir)")
    parser.add_argument("--yamabiko", default=str(default_yamabiko_path()), help="pinned yamabiko checkout (read-only; built into the work dir)")
    parser.add_argument("--work-dir", default=str(default_work_dir()), help="directory for our CLI build, upstream binaries and generated drivers (must be outside the repository)")
    parser.add_argument("--log-dir", default=str(default_log_dir()), help="directory receiving one interop-<timestamp>-<pid>/ folder per run")
    parser.add_argument("--dotnet", default=default_dotnet(), help="dotnet executable")
    parser.add_argument("--go", default=default_go(), help="go executable used to build the pinned upstream binaries and drivers")
    parser.add_argument("--scenario", action="append", default=[], metavar="NAME", help="run only this scenario (repeatable); default: all")
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    parser.add_argument("--list-roles", action="store_true", help="list our-side CLI role table and exit")
    parser.add_argument("--strict", action="store_true", help="treat SKIP as a non-zero outcome")
    parser.add_argument("--no-build", action="store_true", help="reuse artifacts in --work-dir and src/.../bin; fail if any are missing")
    parser.add_argument("--try-provisional", action="store_true", help="attempt candidate argv of roles marked awaiting-contract (the help preflight still rejects options the current parser does not list)")
    parser.add_argument("--allow-other-upstream", action="store_true", help="experiments only: allow an upstream checkout at a different commit")
    parser.add_argument("--allow-modified-upstream", action="store_true", help="experiments only: allow a dirty upstream checkout")
    parser.add_argument("--allow-other-yamabiko", action="store_true", help="experiments only: allow a yamabiko checkout at a different commit")
    parser.add_argument("--allow-modified-yamabiko", action="store_true", help="experiments only: allow a dirty yamabiko checkout")
    parser.add_argument("--echo-timeout", type=float, default=DEFAULT_ECHO_TIMEOUT, help="seconds to retry the UDP echo probe")
    parser.add_argument("--base-bytes", type=int, default=DEFAULT_BASE_BYTES, help="UDP echo payload bytes for direct/wrapper/fake-TCP/VPN scenarios")
    parser.add_argument("--stream-bytes", type=int, default=DEFAULT_STREAM_BYTES, help="TCP payload bytes for Cap312 stream scenarios")
    parser.add_argument("--datagram-bytes", type=int, default=DEFAULT_DATAGRAM_BYTES, help="bytes per UDP datagram for Cap312 stream scenarios (max 1200: one upstream packet)")
    parser.add_argument("--datagram-count", type=int, default=DEFAULT_DATAGRAM_COUNT, help="UDP datagrams echoed per Cap312 stream scenario")
    parser.add_argument("--internal-udp-probe", nargs=4, metavar=("TARGET", "PORT", "TIMEOUT", "PAYLOAD_HEX"), help=argparse.SUPPRESS)
    parser.add_argument("--internal-udp-echo", nargs=2, metavar=("PORT", "TIMEOUT"), help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.internal_udp_probe:
        target, port, timeout, payload_hex = args.internal_udp_probe
        return internal_udp_probe(target, int(port), float(timeout), payload_hex)
    if args.internal_udp_echo:
        port, timeout = args.internal_udp_echo
        return internal_udp_echo(int(port), float(timeout))
    if args.list:
        print_scenario_list()
        return 0
    if args.list_roles:
        print_role_list()
        return 0
    if args.echo_timeout <= 0:
        parser.error("--echo-timeout must be positive")
    if args.base_bytes < 16:
        parser.error("--base-bytes must be at least 16")
    if args.stream_bytes < 16:
        parser.error("--stream-bytes must be at least 16")
    if args.datagram_count < 1:
        parser.error("--datagram-count must be at least 1")
    if not 16 <= args.datagram_bytes <= MAX_DRIVER_DATAGRAM_BYTES:
        parser.error(
            f"--datagram-bytes must be between 16 and {MAX_DRIVER_DATAGRAM_BYTES}: a UDP stream datagram must fit in one upstream packet (MaxDatagram() is under the 1452-byte MaxWire)"
        )
    try:
        selected = select_scenarios(args.scenario)
        harness = Harness(args, selected)
        if args.no_build:
            harness.require_artifacts(selected)
        else:
            harness.build(selected)
        harness.run_all(selected)
        return harness.exit_code(args.strict)
    except HarnessError as exc:
        print(f"interop harness error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interop harness interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
