"""Synthetic normal-background profiles (design section 4 categories).

Generator v2: every normal-profile session uses ONE session-level shared token
bucket across all concurrent flows and both directions. The per-profile caps are
frozen in common.NORMAL_RATE_CAPS_MBPS and bytes are accounted tx/rx separately
for audit. This module changes normal pacing only; tunnel workloads remain on the
frozen 7a427072 implementations.
"""
from __future__ import annotations

import hashlib
import random
import socket
import struct
import threading
import time
from typing import Any

from .common import (
    DEFAULT_SEED,
    NORMAL_PROFILES,
    NORMAL_RATE_BURST_BYTES,
    NORMAL_RATE_CAP_VERSION,
    NORMAL_RATE_CAPS_MBPS,
    utc_now,
)
from .target import pattern_chunk, pattern_digest
from .workloads import DirectTcpAdapter, SessionTokenBucket, _recv_hash, _send_all, _close, TimeoutErrorC1


def _bucket_for_profile(profile: str) -> SessionTokenBucket:
    if profile not in NORMAL_RATE_CAPS_MBPS:
        raise ValueError(f"unknown normal profile {profile}")
    # Decimal Mbit/s -> bytes/s: 1 Mbit/s = 1,000,000 / 8 bytes/s.
    return SessionTokenBucket(NORMAL_RATE_CAPS_MBPS[profile] * 1_000_000.0 / 8.0, NORMAL_RATE_BURST_BYTES)


def _window_done(deadline: float, exc: BaseException | None = None) -> bool:
    if time.monotonic() >= deadline - 0.01:
        return True
    return isinstance(exc, TimeoutErrorC1) and "rate bucket deadline exceeded" in str(exc)


def _download_flow(adapter: Any, host: str, port: int, length: int, seed: int, deadline: float, bucket: SessionTokenBucket) -> tuple[int, int, bool]:
    sock = adapter.connect(host, port, timeout=min(10.0, max(0.001, deadline - time.monotonic())))
    try:
        hdr = b"D" + struct.pack("<QQ", length, seed)
        _send_all(sock, hdr, deadline, bucket)
        got, digest = _recv_hash(sock, length, deadline, bucket)
        good = got == length and digest == pattern_digest(seed, length)
        return got, len(hdr), good
    finally:
        _close(sock)


def _upload_flow(adapter: Any, host: str, port: int, length: int, seed: int, deadline: float, bucket: SessionTokenBucket) -> tuple[int, int, bool]:
    """Upload then drain echo on the same connection; both directions use the shared bucket."""
    sock = adapter.connect(host, port, timeout=min(10.0, max(0.001, deadline - time.monotonic())))
    try:
        _send_all(sock, b"U" + struct.pack("<Q", length), deadline, bucket)
        off = 0
        while off < length and time.monotonic() < deadline:
            n = min(16384, length - off)
            chunk = pattern_chunk(seed, off, n)
            _send_all(sock, chunk, deadline, bucket)
            off += n
        got, digest = _recv_hash(sock, length, deadline, bucket)
        good = off == length and got == length and digest == pattern_digest(seed, length)
        return off, got, good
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
    bucket = _bucket_for_profile(profile)
    rng = random.Random(seed)
    errors: list[str] = []; flows = 0; bytes_total = 0; bytes_received = 0; integrity = True
    lock = threading.Lock()

    if profile == "web":
        concurrency = rng.randint(1, 4)
        def worker(wid: int) -> None:
            nonlocal flows, bytes_total, bytes_received, integrity
            local_rng = random.Random(seed * 100 + wid)
            while time.monotonic() < deadline:
                size = local_rng.choice([2048, 8192, 16384, 65536, 131072])
                try:
                    got, sent, ok = _download_flow(adapter, target_host, target_port, size, local_rng.randrange(1 << 30), min(deadline, time.monotonic() + 15.0), bucket)
                    with lock:
                        flows += 1; bytes_total += got; bytes_received += got; integrity = integrity and ok
                except Exception as e:
                    if _window_done(deadline, e):
                        break
                    with lock: errors.append(f"web flow {wid}: {type(e).__name__}: {e}")
                rem = deadline - time.monotonic()
                if rem > 0:
                    time.sleep(min(local_rng.uniform(0.2, 1.2), rem))
        ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(concurrency)]
        for t in ts: t.start()
        for t in ts: t.join()

    elif profile == "streaming":
        seg = 0
        while time.monotonic() < deadline:
            try:
                got, sent, ok = _download_flow(adapter, target_host, target_port, 256 * 1024, seed + 1000 + seg, min(deadline, time.monotonic() + 10.0), bucket)
                flows += 1; bytes_total += got; bytes_received += got; integrity = integrity and ok
            except Exception as e:
                if _window_done(deadline, e):
                    break
                errors.append(f"streaming segment {seg}: {type(e).__name__}: {e}")
            seg += 1
            rem = deadline - time.monotonic()
            if rem > 0: time.sleep(min(1.5, rem))

    elif profile == "bulk":
        # Size the upload so upload+echo (both charged to the same shared bucket)
        # finish comfortably inside the session window (90% budget, >=0.5 s margin).
        usable_bytes = bucket.rate_bytes_per_s * max(1.0, duration_s - 0.5) * 0.90
        length = int(max(1, (usable_bytes - 18.0) / 2.0))
        try:
            sent, recv, ok = _upload_flow(adapter, target_host, target_port, length, seed + 2000, deadline, bucket)
            flows += 1; bytes_total += sent + recv; bytes_received += recv; integrity = integrity and ok and sent == length and recv == length
        except Exception as e:
            errors.append(f"bulk: {type(e).__name__}: {e}")
            integrity = False

    elif profile == "conferencing":
        if udp_host is None or udp_port is None:
            raise ValueError("conferencing normal profile requires udp_host/udp_port")
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            seq = 0
            while time.monotonic() + 0.05 < deadline:
                size = rng.randint(200, 1200)
                payload = pattern_chunk(seed + 3000, seq * 1500, size)
                if not bucket.acquire(size, deadline, "tx"):
                    break
                try:
                    us.sendto(payload, (udp_host, udp_port))
                except OSError as e:
                    if _window_done(deadline, e):
                        break
                    errors.append(f"conferencing send: {type(e).__name__}: {e}"); integrity = False; break
                flows += 1; bytes_total += size
                us.settimeout(max(0.01, min(1.0, deadline - time.monotonic())))
                try:
                    echo, _addr = us.recvfrom(65535)
                except socket.timeout:
                    if time.monotonic() >= deadline - 0.01:
                        break
                    errors.append("conferencing: echo timeout"); integrity = False; break
                except OSError as e:
                    if _window_done(deadline, e):
                        break
                    errors.append(f"conferencing recv: {type(e).__name__}: {e}"); integrity = False; break
                bytes_received += len(echo)
                if echo != payload:
                    errors.append("conferencing: echo mismatch"); integrity = False; break
                if not bucket.acquire(len(echo), deadline, "rx"):
                    break
                seq += 1
        finally:
            us.close()

    elif profile == "api":
        concurrency = 6
        def worker(wid: int) -> None:
            nonlocal flows, bytes_total, bytes_received, integrity
            local_rng = random.Random(seed * 200 + wid)
            while time.monotonic() < deadline:
                size = local_rng.randint(512, 4096)
                try:
                    got, sent, ok = _download_flow(adapter, target_host, target_port, size, local_rng.randrange(1 << 30), min(deadline, time.monotonic() + 8.0), bucket)
                    with lock:
                        flows += 1; bytes_total += got; bytes_received += got; integrity = integrity and ok
                except Exception as e:
                    if _window_done(deadline, e):
                        break
                    with lock: errors.append(f"api flow {wid}: {type(e).__name__}: {e}")
                rem = deadline - time.monotonic()
                if rem > 0:
                    time.sleep(min(local_rng.uniform(0.01, 0.08), rem))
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
        "flows": flows, "bytes_total": bytes_total, "bytes_received": bytes_received, "errors": errors[:20],
        "rate_cap_version": NORMAL_RATE_CAP_VERSION,
        "rate_cap_mbps": NORMAL_RATE_CAPS_MBPS[profile],
        "rate_limit": bucket.snapshot(),
        "adapter": getattr(adapter, "name", type(adapter).__name__),
    }
