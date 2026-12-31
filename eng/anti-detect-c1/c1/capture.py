"""Linux edge capture and privacy-preserving packet-shape extraction.

Gate capture uses tcpdump with snaplen 96 on a routed-path gateway/namespace,
keeps only the allowlisted shape fields and drops raw PCAP unless an audit sample
is explicitly retained. A pure-Python classic-PCAP reader makes the extractor
testable without root and on Windows.
"""
from __future__ import annotations

import ipaddress
import os
import shutil
import signal
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import Any, Iterator

from .common import C1Error, RAW_SHAPE_KEYS, sha256_file, write_jsonl


class PcapError(C1Error):
    pass


def iter_pcap_packets(data: bytes) -> Iterator[dict[str, Any]]:
    """Yield classic libpcap records (Ethernet/raw-IP/Linux-SLL)."""
    if len(data) < 24:
        raise PcapError("pcap too short for global header")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise PcapError(f"unsupported pcap magic {magic.hex()}")
    g = struct.unpack(endian + "IHHiIII", data[:24])
    _magic, _maj, _min, _tz, _sig, snaplen, network = g
    off = 24
    idx = 0
    while off + 16 <= len(data):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if off + incl_len > len(data):
            raise PcapError(f"truncated packet record {idx}")
        raw = data[off:off + incl_len]
        off += incl_len
        yield {
            "index": idx, "ts_sec": ts_sec, "ts_frac": ts_frac, "nano": nano,
            "incl_len": incl_len, "orig_len": orig_len, "network": network,
            "raw": raw, "snaplen": snaplen,
        }
        idx += 1


def _l3_from_link(raw: bytes, network: int) -> tuple[int, bytes] | None:
    if network == 1:  # Ethernet
        if len(raw) < 14:
            return None
        ethertype = struct.unpack(">H", raw[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88A8) and len(raw) >= off + 4:
            ethertype = struct.unpack(">H", raw[off + 2:off + 4])[0]
            off += 4
        return ethertype, raw[off:]
    if network == 101 or network == 228:  # raw IP, raw IPv4
        if not raw:
            return None
        ver = raw[0] >> 4
        return (0x0800 if ver == 4 else 0x86DD if ver == 6 else 0), raw
    if network == 113:  # Linux cooked SLL
        if len(raw) < 16:
            return None
        proto = struct.unpack(">H", raw[14:16])[0]
        return proto, raw[16:]
    if network == 276:  # Linux cooked SLL2
        if len(raw) < 20:
            return None
        proto = struct.unpack(">H", raw[0:2])[0]
        return proto, raw[20:]
    return None


def _parse_ip_packet(pkt: dict[str, Any]) -> dict[str, Any] | None:
    l3 = _l3_from_link(pkt["raw"], pkt["network"])
    if l3 is None:
        return None
    ethertype, b = l3
    if ethertype == 0x0800:
        if len(b) < 20:
            return None
        vihl = b[0]
        if vihl >> 4 != 4:
            return None
        ihl = (vihl & 0x0F) * 4
        if ihl < 20 or len(b) < ihl:
            return None
        total_len = struct.unpack(">H", b[2:4])[0]
        proto = b[9]
        src = socket.inet_ntop(socket.AF_INET, b[12:16])
        dst = socket.inet_ntop(socket.AF_INET, b[16:20])
        ip_payload_len = max(0, total_len - ihl)
        trans = b[ihl:]
    elif ethertype == 0x86DD:
        if len(b) < 40:
            return None
        if b[0] >> 4 != 6:
            return None
        payload_len = struct.unpack(">H", b[4:6])[0]
        proto = b[6]
        src = socket.inet_ntop(socket.AF_INET6, b[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, b[24:40])
        off = 40
        # Minimal extension-header walk for UDP/TCP port extraction.
        while proto in (0, 43, 60) and len(b) >= off + 2:
            nxt = b[off]
            hlen = (b[off + 1] + 1) * 8
            if hlen <= 0 or len(b) < off + hlen:
                break
            off += hlen
            proto = nxt
        ip_payload_len = max(0, payload_len)
        trans = b[off:]
    else:
        return None
    sport = dport = None
    if proto in (6, 17) and len(trans) >= 4:
        sport, dport = struct.unpack(">HH", trans[:4])
    return {
        "src": src, "dst": dst, "proto": proto,
        "sport": sport, "dport": dport,
        "ip_payload_length": ip_payload_len,
        "udp_datagram_boundary": proto == 17,
    }


def shape_records_from_pcap_bytes(
    data: bytes, session_id: str, client_ip: str, server_ip: str,
    client_port: int | None = None, server_port: int | None = None,
    snaplen_expected: int | None = 96,
) -> dict[str, Any]:
    """Convert classic PCAP bytes to raw shape rows; never returns payload bytes."""
    t0: float | None = None
    records: list[dict[str, Any]] = []
    stats = {"packets_total": 0, "packets_matched": 0, "packets_skipped": 0,
             "non_ip_packets": 0, "ip_mismatched_packets": 0, "first_ts": None, "last_ts": None}
    max_caplen = 0
    for pkt in iter_pcap_packets(data):
        stats["packets_total"] += 1
        max_caplen = max(max_caplen, pkt["incl_len"])
        if snaplen_expected is not None and pkt["snaplen"] not in (0, 65535) and pkt["snaplen"] > snaplen_expected:
            raise PcapError(f"pcap snaplen {pkt["snaplen"]} exceeds required {snaplen_expected}")
        ip = _parse_ip_packet(pkt)
        if ip is None:
            stats["packets_skipped"] += 1
            stats["non_ip_packets"] += 1
            continue
        direction = None
        if ip["src"] == client_ip and ip["dst"] == server_ip:
            if client_port is None or ip["sport"] == client_port:
                if server_port is None or ip["dport"] == server_port:
                    direction = "c2s"
        elif ip["src"] == server_ip and ip["dst"] == client_ip:
            if server_port is None or ip["sport"] == server_port:
                if client_port is None or ip["dport"] == client_port:
                    direction = "s2c"
        if direction is None:
            stats["packets_skipped"] += 1
            stats["ip_mismatched_packets"] += 1
            continue
        ts = float(pkt["ts_sec"]) + float(pkt["ts_frac"]) / (1e9 if pkt["nano"] else 1e6)
        if t0 is None:
            t0 = ts
        rel_us = int(round((ts - t0) * 1_000_000))
        rec = {
            "session_id": session_id,
            "direction": direction,
            "relative_time_us": max(0, rel_us),
            "packet_wire_length": int(pkt["orig_len"]),
            "ip_payload_length": int(ip["ip_payload_length"]),
            "udp_datagram_boundary": bool(ip["udp_datagram_boundary"]),
        }
        if set(rec.keys()) != set(RAW_SHAPE_KEYS):
            raise C1Error("internal raw-shape key leak")
        records.append(rec)
        stats["packets_matched"] += 1
        stats["last_ts"] = ts
    stats["first_ts"] = t0
    stats["max_caplen"] = max_caplen
    return {"session_id": session_id, "records": records, "stats": stats}


def shape_records_from_pcap_file(
    pcap_path: Path | str, session_id: str, client_ip: str, server_ip: str,
    client_port: int | None = None, server_port: int | None = None,
    snaplen_expected: int | None = 96,
) -> dict[str, Any]:
    return shape_records_from_pcap_bytes(
        Path(pcap_path).read_bytes(), session_id, client_ip, server_ip,
        client_port=client_port, server_port=server_port, snaplen_expected=snaplen_expected)


class TcpdumpCapturer:
    """Root/sudo tcpdump wrapper for one session capture (Linux gate only)."""
    def __init__(self, iface: str, bpf_filter: str, out_pcap: Path | str, snaplen: int = 96, use_sudo: bool = False, tcpdump_bin: str | None = None) -> None:
        if os.name != "posix":
            raise C1Error("gate capture requires Linux/POSIX tcpdump; loopback/Windows runs are non-gate only")
        if snaplen != 96:
            raise C1Error("frozen C1 snaplen is 96")
        self.iface, self.bpf_filter, self.out_pcap = iface, bpf_filter, Path(out_pcap)
        self.snaplen = snaplen
        self.use_sudo = use_sudo
        self.tcpdump_bin = tcpdump_bin or shutil.which("tcpdump") or ""
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> "TcpdumpCapturer":
        if not self.tcpdump_bin:
            raise C1Error("tcpdump not found on this host")
        self.out_pcap.parent.mkdir(parents=True, exist_ok=True)
        if self.out_pcap.exists():
            raise C1Error(f"refusing to overwrite existing pcap {self.out_pcap}")
        cmd = ([self.tcpdump_bin] if not self.use_sudo else ["sudo", "-n", self.tcpdump_bin]) + [
            "-i", self.iface, "-s", str(self.snaplen), "-U", "-B", "4096",
            "-w", str(self.out_pcap), self.bpf_filter,
        ]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
                raise C1Error(f"tcpdump exited early ({self.proc.returncode}): {err.strip()[:500]}")
            if self.out_pcap.exists() and self.out_pcap.stat().st_size >= 24:
                return self
            time.sleep(0.05)
        self.stop()
        raise C1Error("tcpdump did not produce a pcap within 5 s")

    def stop(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=5.0)
        self.proc = None

    def __enter__(self) -> "TcpdumpCapturer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
