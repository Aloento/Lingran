"""Frozen C1 workloads and product-agnostic local SOCKS5 adapter.

The same application generator drives every candidate through its documented local
SOCKS5 listener (S2 thin CLI, upstream yamabiko in the gate platform). All payloads
are deterministic synthetic patterns; only byte counts and SHA-256 digests are logged.
"""
from __future__ import annotations

import hashlib
import ipaddress
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .common import C1Error, DEFAULT_SEED, WORKLOADS, utc_now
from .target import pattern_chunk, pattern_digest


class TimeoutErrorC1(TimeoutError):
    pass


class DirectTcpAdapter:
    name = "direct"
    def __init__(self, host: str = "127.0.0.1", port: int = 0, timeout: float = 10.0) -> None:
        self.host, self.port, self.default_timeout = host, port, timeout

    def connect(self, target_host: str, target_port: int, timeout: float = 10.0) -> socket.socket:
        s = socket.create_connection((target_host, target_port), timeout=min(timeout, self.default_timeout))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return s


class Socks5TcpAdapter:
    """RFC 1928 SOCKS5 CONNECT (no-auth, IPv4/IPv6/domain) through a local listener."""
    def __init__(self, proxy_host: str, proxy_port: int) -> None:
        self.proxy_host, self.proxy_port = proxy_host, int(proxy_port)
        self.name = f"socks5://{proxy_host}:{proxy_port}"

    def connect(self, target_host: str, target_port: int, timeout: float = 10.0) -> socket.socket:
        deadline = time.monotonic() + timeout
        s = socket.create_connection((self.proxy_host, self.proxy_port), timeout=timeout)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            s.sendall(b"\x05\x01\x00")
            if _recv_exact_sock(s, 2, deadline) != b"\x05\x00":
                raise C1Error("SOCKS5 greeting rejected")
            try:
                ip = ipaddress.ip_address(target_host)
                if ip.version == 4:
                    addr = b"\x01" + ip.packed
                else:
                    addr = b"\x04" + ip.packed
            except ValueError:
                hb = target_host.encode("idna")
                if len(hb) > 255:
                    raise C1Error("target hostname too long for SOCKS5")
                addr = b"\x03" + bytes([len(hb)]) + hb
            s.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", int(target_port)))
            head = _recv_exact_sock(s, 4, deadline)
            if head[0] != 5 or head[1] != 0:
                raise C1Error(f"SOCKS5 CONNECT failed rep={head[1]}")
            if head[3] == 1:
                _recv_exact_sock(s, 4 + 2, deadline)
            elif head[3] == 3:
                ln = _recv_exact_sock(s, 1, deadline)[0]
                _recv_exact_sock(s, ln + 2, deadline)
            elif head[3] == 4:
                _recv_exact_sock(s, 16 + 2, deadline)
            else:
                raise C1Error(f"SOCKS5 unknown address type {head[3]}")
            return s
        except Exception:
            s.close()
            raise


def _recv_exact_sock(sock: socket.socket, n: int, deadline: float | None = None) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutErrorC1("socket read past deadline")
            sock.settimeout(min(1.0, rem))
        else:
            sock.settimeout(10.0)
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout as e:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutErrorC1("socket read timeout") from e
            continue
        if not chunk:
            raise ConnectionError("connection closed before expected bytes")
        buf.extend(chunk)
    return bytes(buf)


class RateLimiter:
    """Thread-safe cumulative byte pacer; zero/None means unlimited."""
    def __init__(self, bytes_per_s: float | None) -> None:
        self.rate = float(bytes_per_s) if bytes_per_s and bytes_per_s > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def consume(self, n: int, stop_event: threading.Event | None = None) -> None:
        if self.rate <= 0 or n <= 0:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + n / self.rate
            wait = start - now
        if wait > 0:
            if stop_event is not None:
                stop_event.wait(wait)
            else:
                time.sleep(wait)


def _rate(bytes_per_s: float) -> RateLimiter:
    return RateLimiter(bytes_per_s)


class SessionTokenBucket:
    """Thread-safe session-level token bucket shared by all flows and both directions.

    Generator v2 normal profiles use exactly one instance per 30 s session. Every
    application byte sent or received is acquired from this bucket (tx/rx accounted
    separately for audit). Tokens replenish continuously at rate_bytes_per_s and are
    capped at capacity_bytes (also the maximum single acquire size). A deadline-aware
    acquire refuses to wait past the session deadline instead of overrunning the
    observation window.
    """

    def __init__(self, rate_bytes_per_s: float, capacity_bytes: int = 8192) -> None:
        if rate_bytes_per_s <= 0 or capacity_bytes <= 0:
            raise ValueError("rate and capacity must be positive")
        self.rate_bytes_per_s = float(rate_bytes_per_s)
        self.capacity_bytes = int(capacity_bytes)
        self._tokens = float(self.capacity_bytes)
        self._last = time.monotonic()
        self._started = self._last
        self._cond = threading.Condition()
        self.bytes_tx = 0
        self.bytes_rx = 0
        self.total_consumed = 0
        self.deadline_denied = 0
        self.requests = 0

    def acquire(self, n: int, deadline: float | None = None, direction: str = "other") -> bool:
        """Acquire n tokens, waiting as needed; return False if deadline would be exceeded."""
        n = int(n)
        if n <= 0:
            return True
        if n > self.capacity_bytes:
            raise ValueError(f"acquire {n} exceeds token bucket capacity {self.capacity_bytes}")
        with self._cond:
            self.requests += 1
            while True:
                now = time.monotonic()
                elapsed = now - self._last
                if elapsed > 0:
                    self._tokens = min(float(self.capacity_bytes), self._tokens + elapsed * self.rate_bytes_per_s)
                    self._last = now
                if self._tokens >= n:
                    self._tokens -= n
                    self.total_consumed += n
                    if direction == "tx":
                        self.bytes_tx += n
                    elif direction == "rx":
                        self.bytes_rx += n
                    return True
                wait = (n - self._tokens) / self.rate_bytes_per_s
                if deadline is not None and now + wait > deadline:
                    self.deadline_denied += 1
                    return False
                timeout = wait if deadline is None else min(wait, max(0.0, deadline - now))
                if timeout <= 0:
                    if deadline is not None and now >= deadline:
                        self.deadline_denied += 1
                        return False
                    continue
                self._cond.wait(timeout=timeout)

    def snapshot(self) -> dict[str, Any]:
        with self._cond:
            now = time.monotonic()
            elapsed = max(1e-9, now - self._started)
            return {
                "rate_bytes_per_s": self.rate_bytes_per_s,
                "capacity_bytes": self.capacity_bytes,
                "bytes_tx": self.bytes_tx,
                "bytes_rx": self.bytes_rx,
                "total_consumed": self.total_consumed,
                "average_bytes_per_s": self.total_consumed / elapsed,
                "requests": self.requests,
                "deadline_denied": self.deadline_denied,
                "elapsed_s": elapsed,
            }


def _consume(limiter: Any, n: int, deadline: float, direction: str, stop: threading.Event | None = None) -> None:
    if limiter is None or n <= 0:
        return
    if isinstance(limiter, SessionTokenBucket):
        if not limiter.acquire(n, deadline, direction):
            raise TimeoutErrorC1(f"{direction} rate bucket deadline exceeded")
    else:
        limiter.consume(n, stop)


def _set_timeout(sock: socket.socket, deadline: float) -> None:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutErrorC1("operation deadline exceeded")
    sock.settimeout(min(1.0, rem))


def _send_all(sock: socket.socket, data: bytes, deadline: float, limiter: RateLimiter | None = None, stop: threading.Event | None = None) -> None:
    view = memoryview(data)
    off = 0
    chunk_cap = 8192 if isinstance(limiter, SessionTokenBucket) else 16384
    while off < len(view):
        if stop is not None and stop.is_set():
            raise TimeoutErrorC1("sender stopped")
        chunk = view[off:off + chunk_cap]
        _consume(limiter, len(chunk), deadline, "tx", stop)
        _set_timeout(sock, deadline)
        try:
            sent = sock.send(chunk)
        except socket.timeout as e:
            raise TimeoutErrorC1("send timeout") from e
        if sent <= 0:
            raise ConnectionError("socket send returned 0")
        off += sent


def _recv_hash(sock: socket.socket, n: int, deadline: float, limiter: RateLimiter | None = None) -> tuple[int, str]:
    h = hashlib.sha256()
    got = 0
    recv_cap = 8192 if isinstance(limiter, SessionTokenBucket) else 65536
    while got < n:
        _set_timeout(sock, deadline)
        try:
            chunk = sock.recv(min(recv_cap, n - got))
        except socket.timeout as e:
            raise TimeoutErrorC1("receive timeout") from e
        if not chunk:
            raise ConnectionError(f"connection closed after {got}/{n} bytes")
        h.update(chunk)
        got += len(chunk)
        _consume(limiter, len(chunk), deadline, "rx")
    return got, h.hexdigest()


@dataclass
class FlowResult:
    flow: int
    ok: bool = False
    integrity_ok: bool = False
    bytes_sent: int = 0
    bytes_received: int = 0
    duration_ms: float = 0.0
    error: str | None = None
    digests: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("flow", "ok", "integrity_ok", "bytes_sent", "bytes_received", "duration_ms", "error", "digests")}


def _upload_echo(
    sock: socket.socket, length: int, seed: int, deadline: float,
    limiter_up: RateLimiter | None, limiter_down: RateLimiter | None,
    stop: threading.Event, result: FlowResult,
) -> None:
    hdr = b"U" + struct.pack("<Q", length)
    try:
        _send_all(sock, hdr, deadline, limiter_up, stop)
        sent_total = 0
        recv_total = 0
        recv_hash = hashlib.sha256()
        errors: list[BaseException] = []
        def sender() -> None:
            nonlocal sent_total
            try:
                off = 0
                while off < length and not stop.is_set():
                    n = min(16384, length - off)
                    chunk = pattern_chunk(seed, off, n)
                    _send_all(sock, chunk, deadline, limiter_up, stop)
                    off += n
                    sent_total = off
            except BaseException as e:
                errors.append(e)
                stop.set()
        def receiver() -> None:
            nonlocal recv_total
            try:
                while recv_total < length and not stop.is_set():
                    _set_timeout(sock, deadline)
                    try:
                        chunk = sock.recv(min(65536, length - recv_total))
                    except socket.timeout as e:
                        if time.monotonic() >= deadline:
                            raise TimeoutErrorC1("receive timeout") from e
                        continue
                    if not chunk:
                        raise ConnectionError("connection closed during echo")
                    recv_hash.update(chunk)
                    recv_total += len(chunk)
                    if limiter_down is not None:
                        limiter_down.consume(len(chunk))
            except BaseException as e:
                errors.append(e)
                stop.set()
        ts = threading.Thread(target=sender, daemon=True)
        tr = threading.Thread(target=receiver, daemon=True)
        ts.start(); tr.start()
        ts.join(); tr.join()
        result.bytes_sent += sent_total
        result.bytes_received += recv_total
        if errors:
            raise errors[0]
        expected = pattern_digest(seed, length)
        result.digests["upload_expected_sha256"] = expected
        result.digests["upload_echo_received_sha256"] = recv_hash.hexdigest()
        if recv_total != length or recv_hash.hexdigest() != expected:
            raise C1Error(f"echo integrity mismatch received {recv_total}/{length}")
        result.integrity_ok = True
    finally:
        pass


def _download(sock: socket.socket, length: int, seed: int, deadline: float, limiter: RateLimiter | None, result: FlowResult) -> None:
    hdr = b"D" + struct.pack("<QQ", length, seed)
    _send_all(sock, hdr, deadline, limiter, None)
    got, digest = _recv_hash(sock, length, deadline, limiter)
    expected = pattern_digest(seed, length)
    result.bytes_received += got
    result.digests[f"download_{len(result.digests)}_expected_sha256"] = expected
    result.digests[f"download_{len(result.digests)}_received_sha256"] = digest
    if got != length or digest != expected:
        raise C1Error(f"download integrity mismatch received {got}/{length}")
    result.integrity_ok = True


def _upload_sink(sock: socket.socket, length: int, seed: int, deadline: float, limiter: RateLimiter | None, result: FlowResult) -> None:
    """Sequential upload to the sink target (no echo); only upload payload bytes counted."""
    hdr = b"S" + struct.pack("<Q", length)
    _send_all(sock, hdr, deadline, limiter, None)
    off = 0
    while off < length:
        n = min(16384, length - off)
        chunk = pattern_chunk(seed, off, n)
        _send_all(sock, chunk, deadline, limiter, None)
        off += n
    result.bytes_sent += off
    result.digests["upload_sink_sent_sha256"] = pattern_digest(seed, length)
    if off != length:
        raise C1Error(f"upload sink sent mismatch {off}/{length}")


def _close(sock: socket.socket | None) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def _connect(adapter: Any, host: str, port: int, timeout: float) -> socket.socket:
    if timeout <= 0:
        raise TimeoutErrorC1("connect deadline exceeded")
    return adapter.connect(host, port, timeout=timeout)


def run_workload(
    workload_id: str,
    adapter: Any,
    target_host: str,
    target_port: int,
    seed: int = DEFAULT_SEED,
    max_observation_s: float | None = None,
    connect_timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Run one frozen workload over adapter; return integrity/timing metadata only."""
    if workload_id not in WORKLOADS:
        raise C1Error(f"unknown workload {workload_id!r}")
    spec = WORKLOADS[workload_id]
    cap_s = float(max_observation_s if max_observation_s is not None else spec["max_observation_s"])
    started_utc = utc_now()
    t0 = time.monotonic()
    deadline = t0 + cap_s
    flows: list[FlowResult] = []
    errors: list[str] = []
    timed_out = False
    completed = False

    def run_flow(idx: int, fn: Any) -> FlowResult:
        nonlocal timed_out
        fr = FlowResult(flow=idx)
        ft0 = time.monotonic()
        sock: socket.socket | None = None
        try:
            fn(fr, deadline)
            fr.ok = True
        except TimeoutError as e:
            timed_out = True
            fr.error = f"timeout: {e}"
        except Exception as e:
            fr.error = f"{type(e).__name__}: {e}"
            errors.append(f"flow {idx}: {fr.error}")
        finally:
            fr.duration_ms = (time.monotonic() - ft0) * 1000.0
            flows.append(fr)
        return fr

    if workload_id == "W1":
        sock = None
        try:
            sock = _connect(adapter, target_host, target_port, min(connect_timeout_s, max(0.001, deadline - time.monotonic())))
            while time.monotonic() < deadline:
                time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
            completed = True
        except TimeoutError as e:
            timed_out = True
            errors.append(f"W1 timeout: {e}")
        except Exception as e:
            errors.append(f"W1 {type(e).__name__}: {e}")
        finally:
            _close(sock)
        flows.append(FlowResult(flow=0, ok=completed, integrity_ok=completed, duration_ms=(time.monotonic() - t0) * 1000.0, error=None if completed else (errors[-1] if errors else None)))

    elif workload_id == "W2":
        cap_bps = spec["cap_mbps"] * 1e6
        limiter = _rate(cap_bps / 8.0)
        for i in range(100):
            if time.monotonic() >= deadline:
                timed_out = True
                break
            fr = FlowResult(flow=i)
            ft0 = time.monotonic()
            sock = None
            try:
                sock = _connect(adapter, target_host, target_port, min(connect_timeout_s, max(0.001, deadline - time.monotonic())))
                stop = threading.Event()
                _upload_echo(sock, 1024, seed + i, deadline, limiter, limiter, stop, fr)
                fr.ok = True
            except TimeoutError as e:
                timed_out = True
                fr.error = f"timeout: {e}"
            except Exception as e:
                fr.error = f"{type(e).__name__}: {e}"
                errors.append(f"flow {i}: {fr.error}")
            finally:
                fr.duration_ms = (time.monotonic() - ft0) * 1000.0
                _close(sock)
                flows.append(fr)
            if i < 99 and time.monotonic() < deadline:
                time.sleep(min(0.010, max(0.0, deadline - time.monotonic())))
        completed = len(flows) == 100 and all(f.ok and f.integrity_ok for f in flows) and not timed_out

    elif workload_id == "W3":
        limiter = _rate(spec["cap_mbps"] * 1e6 / 8.0)
        sock = None
        fr = FlowResult(flow=0)
        ft0 = time.monotonic()
        try:
            sock = _connect(adapter, target_host, target_port, min(connect_timeout_s, max(0.001, deadline - time.monotonic())))
            # Frozen design W3: one connection, 1 MiB upload then 1 MiB download
            # sequentially. Use the non-echoing sink target for the upload phase so
            # the realized workload is exactly 1 MiB up + 1 MiB down (not 1 up + 2 down).
            _upload_sink(sock, 1024 * 1024, seed + 1, deadline, limiter, fr)
            _download(sock, 1024 * 1024, seed + 2, deadline, limiter, fr)
            fr.ok = True
        except TimeoutError as e:
            timed_out = True; fr.error = f"timeout: {e}"
        except Exception as e:
            fr.error = f"{type(e).__name__}: {e}"; errors.append(f"W3: {fr.error}")
        finally:
            fr.duration_ms = (time.monotonic() - ft0) * 1000.0
            _close(sock); flows.append(fr)
        completed = fr.ok and fr.integrity_ok and not timed_out

    elif workload_id == "W4":
        one_way_bps = 2e6  # fixed 2 Mbit/s each direction (4 Mbit/s total)
        up_lim = _rate(one_way_bps / 8.0)
        down_lim = _rate(one_way_bps / 8.0)
        # Fits the 30 s observation cap including connect/handshake/header overhead: 29 s of 2 Mbit/s payload.
        upload_len = int(one_way_bps / 8.0 * 29.0)
        sock = None
        fr = FlowResult(flow=0)
        ft0 = time.monotonic()
        try:
            sock = _connect(adapter, target_host, target_port, min(connect_timeout_s, max(0.001, deadline - time.monotonic())))
            stop = threading.Event()
            _upload_echo(sock, upload_len, seed + 3, deadline, up_lim, down_lim, stop, fr)
            fr.ok = True
        except TimeoutError as e:
            timed_out = True; fr.error = f"timeout: {e}"
        except Exception as e:
            fr.error = f"{type(e).__name__}: {e}"; errors.append(f"W4: {fr.error}")
        finally:
            fr.duration_ms = (time.monotonic() - ft0) * 1000.0
            _close(sock); flows.append(fr)
        completed = fr.ok and fr.integrity_ok and not timed_out

    elif workload_id == "W5":
        limiter = _rate(spec["cap_mbps"] * 1e6 / 8.0)
        results: list[FlowResult | None] = [None] * 8
        threads: list[threading.Thread] = []
        for i in range(8):
            def worker(idx: int = i) -> None:
                fr = FlowResult(flow=idx)
                ft0 = time.monotonic()
                sock = None
                try:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutErrorC1("workload deadline before start")
                    time.sleep(min(0.1 * idx / 7.0, max(0.0, rem)))
                    sock = _connect(adapter, target_host, target_port, min(connect_timeout_s, max(0.001, deadline - time.monotonic())))
                    _download(sock, 256 * 1024, seed + 10 + idx, deadline, limiter, fr)
                    fr.ok = True
                except TimeoutError as e:
                    fr.error = f"timeout: {e}"
                    nonlocal timed_out
                    timed_out = True
                except Exception as e:
                    fr.error = f"{type(e).__name__}: {e}"
                    errors.append(f"W5 flow {idx}: {fr.error}")
                finally:
                    fr.duration_ms = (time.monotonic() - ft0) * 1000.0
                    _close(sock)
                    results[idx] = fr
            t = threading.Thread(target=worker, daemon=True)
            threads.append(t); t.start()
        for t in threads:
            t.join()
        flows.extend([f for f in results if f is not None])
        completed = len(flows) == 8 and all(f.ok and f.integrity_ok for f in flows) and not timed_out

    elif workload_id == "W6":
        limiter = _rate(spec["cap_mbps"] * 1e6 / 8.0)
        sock = None
        fr = FlowResult(flow=0)
        ft0 = time.monotonic()
        try:
            sock = _connect(adapter, target_host, target_port, min(connect_timeout_s, max(0.001, deadline - time.monotonic())))
            _download(sock, 512 * 1024, seed + 20, deadline, limiter, fr)
            rem = deadline - time.monotonic()
            if rem <= 30.0:
                raise TimeoutErrorC1("insufficient deadline for 30 s idle")
            time.sleep(30.0)
            _download(sock, 512 * 1024, seed + 21, deadline, limiter, fr)
            fr.ok = True
        except TimeoutError as e:
            timed_out = True; fr.error = f"timeout: {e}"
        except Exception as e:
            fr.error = f"{type(e).__name__}: {e}"; errors.append(f"W6: {fr.error}")
        finally:
            fr.duration_ms = (time.monotonic() - ft0) * 1000.0
            _close(sock); flows.append(fr)
        completed = fr.ok and fr.integrity_ok and not timed_out

    ended_utc = utc_now()
    return {
        "workload": workload_id,
        "name": spec["name"],
        "offered_cap_mbps": spec["cap_mbps"],
        "max_observation_s": cap_s,
        "started_at_utc": started_utc,
        "ended_at_utc": ended_utc,
        "duration_ms": (time.monotonic() - t0) * 1000.0,
        "completed": completed,
        "timed_out": timed_out,
        "integrity_ok": bool(flows) and all(f.integrity_ok for f in flows if f.ok) and completed,
        "bytes_sent": sum(f.bytes_sent for f in flows),
        "bytes_received": sum(f.bytes_received for f in flows),
        "flow_count": len(flows),
        "flows": [f.public() for f in flows],
        "errors": errors[:20],
        "adapter": getattr(adapter, "name", type(adapter).__name__),
        "seed": seed,
    }
