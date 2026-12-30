#!/usr/bin/env python3
"""Target-side TCP/UDP responder for the real Linux L3 E2E gate.

Runs inside the target network namespace. It binds only the addresses owned by
that namespace's loopback interface and records every observed peer address so
the gateway-side test can prove NAT translation and policy isolation.
"""
import argparse
import json
import os
import signal
import socket
import sys
import threading
import time

ALLOWED_V4 = "8.8.8.8"
ALLOWED_V6 = "2606:4700:4700::1111"
DENIED_V4 = "1.1.1.1"
DENIED_V6 = "2606:4700:4700::1112"
TCP_PORT = 8080
UDP_PORT = 5353


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True, help="JSONL event log path")
    parser.add_argument("--ready", required=True, help="file created atomically after every socket is bound")
    args = parser.parse_args()

    lock = threading.Lock()
    log_file = open(args.log, "a", encoding="utf-8", buffering=1)

    def record(event):
        line = json.dumps(event, separators=(",", ":"))
        with lock:
            log_file.write(line + "\n")
            log_file.flush()

    def bind_socket(family, kind, address, port):
        sock = socket.socket(family, kind)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((address, port))
        if kind == socket.SOCK_STREAM:
            sock.listen(16)
        return sock

    def serve_tcp(conn, peer_ip, local, allowed):
        with conn:
            try:
                conn.settimeout(15.0)
                if not allowed:
                    return
                greeting = ("hello local=%s peer=%s\n" % (local, peer_ip)).encode("utf-8")
                conn.sendall(greeting)
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass

    def accept_loop(sock, family, local, allowed):
        while True:
            try:
                conn, peer = sock.accept()
            except OSError:
                return
            peer_ip = peer[0]
            record({
                "kind": "tcp" if allowed else "denied-tcp",
                "family": 4 if family == socket.AF_INET else 6,
                "local": local,
                "port": TCP_PORT,
                "peer": peer_ip,
            })
            threading.Thread(target=serve_tcp, args=(conn, peer_ip, local, allowed), daemon=True).start()

    def udp_loop(sock, family, local, port, allowed):
        while True:
            try:
                data, peer = sock.recvfrom(65535)
            except OSError:
                return
            peer_ip = peer[0]
            record({
                "kind": "udp" if allowed else "denied-udp",
                "family": 4 if family == socket.AF_INET else 6,
                "local": local,
                "port": port,
                "peer": peer_ip,
                "bytes": len(data),
            })
            if allowed:
                text = data.decode("utf-8", "replace")
                reply = ("udp peer=%s data=%s" % (peer_ip, text)).encode("utf-8")
                try:
                    sock.sendto(reply, peer)
                except OSError:
                    pass

    sockets = []
    ready_path = args.ready
    try:
        for family, address in ((socket.AF_INET, ALLOWED_V4), (socket.AF_INET6, ALLOWED_V6)):
            sockets.append(bind_socket(family, socket.SOCK_STREAM, address, TCP_PORT))
        for family in (socket.AF_INET, socket.AF_INET6):
            address = DENIED_V4 if family == socket.AF_INET else DENIED_V6
            sockets.append(bind_socket(family, socket.SOCK_STREAM, address, TCP_PORT))
        for family, address in ((socket.AF_INET, ALLOWED_V4), (socket.AF_INET6, ALLOWED_V6),
                                (socket.AF_INET, DENIED_V4), (socket.AF_INET6, DENIED_V6)):
            sockets.append(bind_socket(family, socket.SOCK_DGRAM, address, UDP_PORT))
    except OSError as exc:
        print("target helper bind failed: %s" % (exc,), file=sys.stderr, flush=True)
        return 1

    for sock in sockets[:4]:
        family = sock.family
        local = sock.getsockname()[0]
        allowed = local in (ALLOWED_V4, ALLOWED_V6)
        threading.Thread(target=accept_loop, args=(sock, family, local, allowed), daemon=True).start()
    for sock in sockets[4:]:
        family = sock.family
        local, port = sock.getsockname()[0], sock.getsockname()[1]
        allowed = local in (ALLOWED_V4, ALLOWED_V6)
        threading.Thread(target=udp_loop, args=(sock, family, local, port, allowed), daemon=True).start()

    temporary = ready_path + ".tmp." + str(os.getpid())
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump({"pid": os.getpid()}, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, ready_path)
    print("READY", flush=True)

    stopping = threading.Event()
    def stop(_signum, _frame):
        stopping.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopping.wait(1.0):
        pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - diagnostic helper must report startup failures on stderr
        print("target helper failed: %r" % (exc,), file=sys.stderr, flush=True)
        sys.exit(1)
