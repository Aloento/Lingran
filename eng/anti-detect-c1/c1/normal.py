"""Synthetic normal-background profiles (design section 4 categories)."""
from __future__ import annotations

import hashlib
import random
import socket
import struct
import threading
import time
from typing import Any

from .common import DEFAULT_SEED, NORMAL_PROFILES, utc_now
from .target import pattern_chunk, pattern_digest
from .workloads import DirectTcpAdapter, RateLimiter, _recv_hash, _send_all, _close, TimeoutErrorC1


def _download_flow(adapter: Any, host: str, port: int, length: int, seed: int, deadline: float, limiter: RateLimiter | None, ok_integrity: bool = True) -> tuple[int, int, bool]:
    sock = adapter.connect(host, port, timeout=min(10.0, max(0.001, deadline - time.monotonic())))
    try:
        _send_all(sock, b"D" + struct.pack("<QQ", length, seed), deadline, limiter, None)
        got, digest = _recv_hash(sock, length, deadline, limiter)
        good = got == length and digest == pattern_digest(seed, length)
        return got, 16, good
    finally:
        _close(sock)


def _upload_flow(adapter: Any, host: str, port: int, length: int, seed: int, deadline: float, limiter: RateLimiter | None) -> tuple[int, int, bool]:
    sock = adapter.connect(host, port, timeout=min(10.0, max(0.001, deadline - time.monotonic())))
    try:
        _send_all(sock, b"U" + struct.pack("<Q", length), deadline, limiter, None)
        off = 0; h = hashlib.sha256()
        while off < length and time.monotonic() < deadline:
            n = min(16384, length - off)
            chunk = pattern_chunk(seed, off, n)
            _send_all(sock, chunk, deadline, limiter, None)
            off += n
        # Drain echo.
        got = 0; h2 = hashlib.sha256()
        while got < length and time.monotonic() < deadline:
            sock.settimeout(min(1.0, max(0.001, deadline - time.monotonic())))
            try:
                c = sock.recv(min(65536, length - got))
            except socket.timeout:
                continue
            if not c:
                break
            h2.update(c); got += len(c)
        return off, got, off == length and got == length and h2.hexdigest() == pattern_digest(seed, length)
    finally:
        _close(sock)


def run_normal_profile(
    profile: str,
    adapter: Any,
    target_host: str,
    target_port: int,
    seed: int = DEFAULT_SEED,
    duration_s: float = 30.0,
    udp_host: str | None = None,
    udp_port: int | None = None,
) -> dict[str, Any]:
    if profile not in NORMAL_PROFILES:
        raise ValueError(f"unknown normal profile {profile}")
    started = utc_now(); t0 = time.monotonic(); deadline = t0 + duration_s
    rng = random.Random(seed)
    errors: list[str] = []; flows = 0; bytes_total = 0; integrity = True

    if profile == "web":
        concurrency = rng.randint(1, 4)
        lock = threading.Lock()
        def worker(wid: int) -> None:
            nonlocal flows, bytes_total, integrity
            local_rng = random.Random(seed * 100 + wid)
            limiter = RateLimiter(500_000)
            while time.monotonic() < deadline:
                size = local_rng.choice([2048, 8192, 16384, 65536, 131072])
                try:
                    got, sent, ok = _download_flow(adapter, target_host, target_port, size, local_rng.randrange(1 << 30), min(deadline, time.monotonic() + 15.0), limiter)
                    with lock:
                        flows += 1; bytes_total += got; integrity = integrity and ok
                except Exception as e:
                    if time.monotonic() >= deadline:
                        break
                    with lock: errors.append(f"web flow {wid}: {type(e).__name__}: {e}")
                time.sleep(min(local_rng.uniform(0.2, 1.2), max(0.0, deadline - time.monotonic())))
        ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(concurrency)]
        for t in ts: t.start()
        for t in ts: t.join()

    elif profile == "streaming":
        limiter = RateLimiter(1_500_000 / 8.0)
        seg = 0
        while time.monotonic() < deadline:
            try:
                got, sent, ok = _download_flow(adapter, target_host, target_port, 256 * 1024, seed + 1000 + seg, min(deadline, time.monotonic() + 10.0), limiter)
                flows += 1; bytes_total += got; integrity = integrity and ok
            except Exception as e:
                if time.monotonic() >= deadline:
                    break
                errors.append(f"streaming segment {seg}: {type(e).__name__}: {e}")
            seg += 1
            rem = deadline - time.monotonic()
            if rem > 0: time.sleep(min(1.5, rem))

    elif profile == "bulk":
        limiter = RateLimiter(2_000_000 / 8.0)
        length = int(2_000_000 / 8.0 * max(1.0, duration_s - 1.0))
        try:
            sent, recv, ok = _upload_flow(adapter, target_host, target_port, length, seed + 2000, deadline, limiter)
            flows += 1; bytes_total += sent + recv; integrity = integrity and ok and sent == length and recv == length
        except Exception as e:
            errors.append(f"bulk: {type(e).__name__}: {e}")
            integrity = False

    elif profile == "conferencing":
        if udp_host is None or udp_port is None:
            raise ValueError("conferencing normal profile requires udp_host/udp_port")
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            seq = 0
            while time.monotonic() < deadline:
                size = rng.randint(200, 1200)
                payload = pattern_chunk(seed + 3000, seq * 1500, size)
                us.sendto(payload, (udp_host, udp_port))
                flows += 1; bytes_total += size
                seq += 1
                rem = deadline - time.monotonic()
                if rem > 0: time.sleep(min(0.020, rem))
        finally:
            us.close()

    elif profile == "api":
        concurrency = 6
        lock = threading.Lock()
        def worker(wid: int) -> None:
            nonlocal flows, bytes_total, integrity
            local_rng = random.Random(seed * 200 + wid)
            while time.monotonic() < deadline:
                size = local_rng.randint(512, 4096)
                try:
                    got, sent, ok = _download_flow(adapter, target_host, target_port, size, local_rng.randrange(1 << 30), min(deadline, time.monotonic() + 8.0), RateLimiter(1_000_000))
                    with lock:
                        flows += 1; bytes_total += got; integrity = integrity and ok
                except Exception as e:
                    if time.monotonic() >= deadline:
                        break
                    with lock: errors.append(f"api flow {wid}: {type(e).__name__}: {e}")
                time.sleep(min(local_rng.uniform(0.01, 0.08), max(0.0, deadline - time.monotonic())))
        ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(concurrency)]
        for t in ts: t.start()
        for t in ts: t.join()

    # Observation window for a normal session is 30 s; if work finished early, remain idle to boundary.
    if time.monotonic() < deadline:
        time.sleep(max(0.0, deadline - time.monotonic()))
    return {
        "profile": profile, "started_at_utc": started, "ended_at_utc": utc_now(),
        "duration_ms": (time.monotonic() - t0) * 1000.0,
        "completed": len(errors) == 0 and integrity, "integrity_ok": integrity,
        "flows": flows, "bytes_total": bytes_total, "errors": errors[:20],
        "adapter": getattr(adapter, "name", type(adapter).__name__),
    }
