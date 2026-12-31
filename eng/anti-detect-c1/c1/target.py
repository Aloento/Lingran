"""Deterministic synthetic target service for the C1 application generator.
Only synthetic, seeded byte patterns cross this service; no plaintext is logged.
Protocol:
  U + <Q upload_len> + upload_len bytes  -> echo the same bytes immediately (full duplex)
  S + <Q upload_len> + upload_len bytes  -> sink: read and discard upload bytes (no echo)
  D + <Q download_len> + <Q seed>        -> deterministic pattern bytes
"""
from __future__ import annotations

import hashlib
import socket
import socketserver
import struct
import threading
from typing import Any


def pattern_chunk(seed: int, offset: int, n: int) -> bytes:
    """Deterministic 32-byte-block pattern; supports arbitrary offsets."""
    out = bytearray()
    block = offset // 32
    skip = offset % 32
    seed_b = struct.pack("<Q", seed & 0xFFFFFFFFFFFFFFFF)
    while len(out) < n:
        d = hashlib.sha256(seed_b + struct.pack("<Q", block & 0xFFFFFFFFFFFFFFFF)).digest()
        block += 1
        if skip:
            d = d[skip:]
            skip = 0
        out.extend(d)
    return bytes(out[:n])


_digest_cache: dict[tuple[int, int], str] = {}
_digest_lock = threading.Lock()


def pattern_digest(seed: int, length: int) -> str:
    key = (seed, length)
    with _digest_lock:
        if key in _digest_cache:
            return _digest_cache[key]
    h = hashlib.sha256()
    off = 0
    while off < length:
        n = min(65536, length - off)
        h.update(pattern_chunk(seed, off, n))
        off += n
    d = h.hexdigest()
    with _digest_lock:
        _digest_cache[key] = d
    return d


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


class _TargetHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                op = sock.recv(1)
                if not op:
                    return
                if op == b"U":
                    upload_len = struct.unpack("<Q", _recv_exact(sock, 8))[0]
                    if upload_len > 512 * 1024 * 1024:
                        return
                    remaining = upload_len
                    while remaining > 0:
                        data = sock.recv(min(65536, remaining))
                        if not data:
                            return
                        sock.sendall(data)
                        remaining -= len(data)
                elif op == b"S":
                    upload_len = struct.unpack("<Q", _recv_exact(sock, 8))[0]
                    if upload_len > 512 * 1024 * 1024:
                        return
                    remaining = upload_len
                    while remaining > 0:
                        data = sock.recv(min(65536, remaining))
                        if not data:
                            return
                        remaining -= len(data)
                elif op == b"D":
                    head = _recv_exact(sock, 16)
                    download_len, seed = struct.unpack("<QQ", head)
                    if download_len > 512 * 1024 * 1024:
                        return
                    off = 0
                    while off < download_len:
                        n = min(32768, download_len - off)
                        sock.sendall(pattern_chunk(seed, off, n))
                        off += n
                else:
                    return
        except (ConnectionError, OSError, EOFError):
            return


class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class TargetServer:
    """Context-managed local synthetic TCP target (bind loopback by default)."""
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = _ThreadingTCPServer((host, port), _TargetHandler)
        self.host, self.port = self._server.server_address[:2]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def start(self) -> "TargetServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "TargetServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


class UdpEchoServer:
    """Simple UDP echo target for local non-gate mechanics of normal profiles."""
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.host, self.port = self.sock.getsockname()[:2]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        self.sock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
                self.sock.sendto(data, addr)
            except socket.timeout:
                continue
            except OSError:
                return

    def start(self) -> "UdpEchoServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "UdpEchoServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


if __name__ == "__main__":
    import argparse, time
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    with TargetServer(args.host, args.port) as srv:
        print(f"TARGET_READY {srv.host}:{srv.port}", flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
