#!/usr/bin/env python3
"""Lingran perf-tun lab: real ProxyTunHost/CLI TUN + ServerHost over isolated namespaces.

Topology (all contained in netns pft-c / pft-s, all files under D):
  pft-c veth 10.88.0.1/30  <-> 10.88.0.2/30 veth pft-s
  raw appearance TUNs: pft-craw (client ns), pft-sraw (server ns)
  carrier bind address 10.66.0.2 lives on lo in pft-s (StreamCore UDP / TLS-TCP / cover);
  only TCP dport 8444 is policy-routed into pft-sraw so the raw listener sees it.
  target echo endpoints 10.98.0.2 / 2001:db8:98::2 live on lo in pft-s.
  client ProxyTunHost captures 10.98.0.0/24 and 2001:db8:98::/64 (split mode).

Usage (A1, root; D and DOTNET are constants below):
  local:  bash tests/perf-tun-20270102/publish-linux-arm64.sh
  local:  scp tmp/perf-tun-publish/publish-linux-arm64.tar.gz ubuntu@100.96.0.7:/home/ubuntu/perf-tun-20270102/
  A1:     cd ~/perf-tun-20270102 && rm -rf cli server && tar -xzf publish-linux-arm64.tar.gz
          sudo -n python3 perf_lab.py setup
          sudo -n python3 perf_lab.py all --cells smoke,1/20,5/120
          sudo -n python3 perf_lab.py all --cells 5/120          # one cell
          sudo -n python3 perf_lab.py down                      # cleanup netns
  Extra steady-state UDP sweep (fresh client per carrier, rates in Mbps):
          sudo -n python3 udp_diag.py 5 120 5,10,20,40
  Summary table from results/summary-*.json: python3 summarize.py

What setup writes under D: pki/{ca.pem,ca.key,server.pem,server.key} (RSA2048, SAN DNS:edge.test,
IP:10.66.0.2,10.88.0.2,127.0.0.1, chmod 600), admission.key (base64 32B shared FastTCP admission key),
token.txt via `Lingran.ServerHost.dll token issue`, tokens/ store, server.json (manualPem, cover welcome,
StreamCore + TLS-TCP fallback + fastTcpRaw enabled on pft-sraw:8444 lossyWan, allow-list for target /24 and
2001:db8:98::/64), config/client-{streamcore,raw,tlstcp}.json (raw-only = profile streamCore + fastTcpRaw
without fastTcpFallback; streamcore-only = tcpFallback/fastTcpFallback false; tlsTcp-only = profile tlsTcp;
all include explicit policy route rules for private target CIDRs and tun split routes).
Probe matrix per cell: tcp-bulk 2MiB warmup + 8MiB measured, tcp-ping 60 x 64B, udp-echo 2000 x 1200B
paced at 20 Mbps with a warmup that waits for the first UDP reply (association readiness), icmp v4/v6 80 x
1200B at 50 ms interval. netem both veths: delay rtt/2, rate 100mbit, limit 700 pkts; loss only on client
veth egress. Per-carrier results include carrier log line, probes, CPU seconds, TUN/veth/raw-TUN counters and
qdisc dropped/backlog deltas. Deadline/rollback state is recorded per carrier.
"""
import argparse, base64, hashlib, json, os, re, secrets, select, shutil, signal, socket, struct, subprocess, sys, threading, time, traceback

D = "/home/ubuntu/perf-tun-20270102"
DOTNET = "/home/ubuntu/dotnet-sdk11/dotnet"
DOTNET_ROOT = "/home/ubuntu/dotnet-sdk11"
NS_C, NS_S = "pft-c", "pft-s"
VC, VS = "pft-cv", "pft-sv"
RAWC, RAWS = "pft-craw", "pft-sraw"
C_ADDR, S_ADDR = "10.66.0.1", "10.66.0.2"
V_C, V_S = "10.88.0.1", "10.88.0.2"
T4, T6 = "10.98.0.2", "2001:db8:98::2"
COVER_PORT, QS_PORT, RAW_PORT = 9443, 8443, 8444
TCP_BULK_PORT, UDP_ECHO_PORT, TCP_ECHO_PORT = 7001, 7002, 7003
SCRIPT = os.path.abspath(__file__)


def run(cmd, check=True, env=None, timeout=None, text=True, input=None):
    p = subprocess.run(cmd, text=text, capture_output=True, env=env, timeout=timeout, input=input)
    if check and p.returncode != 0:
        raise RuntimeError("command failed rc=%s: %s\nstdout=%s\nstderr=%s" % (
            p.returncode, " ".join(cmd), (p.stdout or "")[-2000:], (p.stderr or "")[-2000:]))
    return p


def ns_cmd(ns, cmd):
    return ["ip", "netns", "exec", ns] + cmd


def dotnet_env(extra=None):
    env = os.environ.copy()
    env["DOTNET_ROOT"] = DOTNET_ROOT
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    env["DOTNET_NOLOGO"] = "1"
    if extra:
        env.update(extra)
    return env


def read_text(path, default=""):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def wait_for_line(path, needle, proc=None, timeout=45.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_text(path)
        if needle in txt:
            return True
        if proc is not None and proc.poll() is not None:
            # give the file one last chance to flush
            txt = read_text(path)
            if needle in txt:
                return True
            raise RuntimeError("process exited rc=%s before '%s' appeared in %s\n--- tail ---\n%s" % (
                proc.returncode, needle, path, txt[-4000:]))
        time.sleep(interval)
    raise RuntimeError("timeout waiting for '%s' in %s\n--- tail ---\n%s" % (needle, path, read_text(path)[-4000:]))


def read_stat_cpu(pid):
    try:
        with open("/proc/%d/stat" % pid, "r") as f:
            data = f.read()
        rest = data[data.rfind(")") + 2:].split()
        # fields after comm: state=3 -> utime field 14 => index 11, stime => index 12
        return (int(rest[11]) + int(rest[12])) / os.sysconf("SC_CLK_TCK")
    except Exception:
        return None


def ns_counter(ns, dev, name):
    p = run(ns_cmd(ns, ["cat", "/sys/class/net/%s/statistics/%s" % (dev, name)]), check=False)
    try:
        return int(p.stdout.strip())
    except Exception:
        return 0


def snapshot_counters():
    out = {}
    for label, ns, dev in [("c_tun0", NS_C, "tun0"), ("c_veth", NS_C, VC), ("c_rawtun", NS_C, RAWC), ("s_veth", NS_S, VS), ("s_rawtun", NS_S, RAWS)]:
        out[label] = {
            "rx_packets": ns_counter(ns, dev, "rx_packets"), "tx_packets": ns_counter(ns, dev, "tx_packets"),
            "rx_bytes": ns_counter(ns, dev, "rx_bytes"), "tx_bytes": ns_counter(ns, dev, "tx_bytes"),
            "rx_dropped": ns_counter(ns, dev, "rx_dropped"), "tx_dropped": ns_counter(ns, dev, "tx_dropped"),
        }
    return out


def qdisc_snapshot(ns, dev):
    p = run(ns_cmd(ns, ["tc", "-s", "qdisc", "show", "dev", dev]), check=False)
    text = (p.stdout or "") + (p.stderr or "")
    parsed = {"dropped": 0, "overlimits": 0, "requeues": 0, "backlog": 0}
    for m in re.finditer(r"dropped (\d+)", text):
        parsed["dropped"] += int(m.group(1))
    for m in re.finditer(r"overlimits (\d+)", text):
        parsed["overlimits"] += int(m.group(1))
    for m in re.finditer(r"requeues (\d+)", text):
        parsed["requeues"] += int(m.group(1))
    for m in re.finditer(r"backlog (\d+)", text):
        parsed["backlog"] += int(m.group(1))
    return {"text": text, "parsed": parsed}


def setup_files():
    os.makedirs(D + "/pki", exist_ok=True)
    os.makedirs(D + "/run", exist_ok=True)
    os.makedirs(D + "/results", exist_ok=True)
    ca_key, ca = D + "/pki/ca.key", D + "/pki/ca.pem"
    srv_key, srv_csr, srv_cert = D + "/pki/server.key", D + "/pki/server.csr", D + "/pki/server.pem"
    ext = D + "/pki/server-ext.cnf"
    if not (os.path.exists(ca) and os.path.exists(srv_cert) and os.path.exists(srv_key)):
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca,
             "-days", "30", "-subj", "/CN=Lingran Perf Lab Root CA",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", srv_key, "-out", srv_csr,
             "-subj", "/CN=edge.test"])
        with open(ext, "w") as f:
            f.write("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=DNS:edge.test,IP:10.66.0.2,IP:10.88.0.2,IP:127.0.0.1\n")
        run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
             "-out", srv_cert, "-days", "30", "-sha256", "-extfile", ext])
    os.chmod(ca_key, 0o600); os.chmod(srv_key, 0o600); os.chmod(srv_cert, 0o600)
    if os.path.exists(srv_csr):
        os.remove(srv_csr)

    key_file = D + "/admission.key"
    if not os.path.exists(key_file):
        with open(key_file, "w") as f:
            f.write(base64.b64encode(secrets.token_bytes(32)).decode() + "\n")
        os.chmod(key_file, 0o600)

    store = D + "/tokens"
    token_file = D + "/token.txt"
    if not os.path.exists(token_file):
        env = dotnet_env()
        run([DOTNET, D + "/server/Lingran.ServerHost.dll", "token", "issue", "--store", store,
             "--label", "perf-tun-lab", "--lifetime-days", "1", "--output", token_file], env=env)
        os.chmod(token_file, 0o600)
    if os.path.exists(store):
        os.chmod(store, 0o700)
    if os.path.exists(token_file):
        os.chmod(token_file, 0o600)

    server_cfg = {
        "version": 1,
        "domains": ["edge.test"],
        "listeners": [{"id": "cover", "bind": S_ADDR, "port": COVER_PORT}],
        "certificate": {"kind": "manualPem",
                        "certificate": {"path": srv_cert}, "privateKey": {"path": srv_key}},
        "cover": {"mode": "welcome", "welcome": {"brandName": "Lingran Perf Lab"}},
        "quicStream": {
            "profile": "streamCore",
            "tcpFallback": True,
            "fastTcpRaw": {"enabled": True, "port": RAW_PORT, "protocolProfile": "lossyWan",
                           "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY",
                           "linuxTunInterface": RAWS},
            "bind": S_ADDR,
            "port": QS_PORT,
            "tokenStoreDirectory": store,
            "allow": [
                {"cidr": "10.98.0.0/24", "ports": [TCP_BULK_PORT, UDP_ECHO_PORT, TCP_ECHO_PORT]},
                {"cidr": "2001:db8:98::/64", "ports": [TCP_BULK_PORT, UDP_ECHO_PORT, TCP_ECHO_PORT]},
            ],
        },
    }
    write_json(D + "/server.json", server_cfg)

    base = {
        "version": 1,
        "localProxy": {"bind": "127.0.0.1", "port": 17890},
        "nodes": [{
            "id": "lab", "name": "Lab",
            "endpoint": "https://%s:%d/" % (S_ADDR, QS_PORT),
            "serverName": "edge.test",
            "credential": {"kind": "environment", "name": "LINGRAN_TOKEN"},
        }],
        "pools": [{"id": "primary", "members": ["lab"], "selector": "failover"}],
        "policy": {"defaultPool": "primary", "rulesVersion": 1, "rules": [
            {"id": "lab-target-v4", "match": {"destinationCidr": ["10.98.0.0/24"]}, "action": "route", "pool": "primary"},
            {"id": "lab-target-v6", "match": {"destinationCidr": ["2001:db8:98::/64"]}, "action": "route", "pool": "primary"},
        ]},
        "tun": {"mode": "split", "includeIpv6": True, "routes": ["10.98.0.0/24", "2001:db8:98::/64"]},
    }
    import copy
    c_stream = copy.deepcopy(base)
    c_stream["quicStream"] = {"profile": "streamCore", "tcpFallback": False, "fastTcpFallback": False}
    write_json(D + "/config/client-streamcore.json", c_stream)
    c_raw = copy.deepcopy(base)
    c_raw["quicStream"] = {
        "profile": "streamCore",
        "tcpFallback": False,
        "fastTcpRaw": {
            "coverBaseUri": "https://%s:%d/" % (S_ADDR, COVER_PORT),
            "localAddress": C_ADDR,
            "serverAddress": S_ADDR,
            "serverPort": RAW_PORT,
            "linuxTunInterface": RAWC,
            "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY",
            "protocolProfile": "lossyWan",
        },
    }
    write_json(D + "/config/client-raw.json", c_raw)
    c_tls = copy.deepcopy(base)
    c_tls["quicStream"] = {"profile": "tlsTcp"}
    write_json(D + "/config/client-tlstcp.json", c_tls)


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
    os.chmod(path, 0o600)


def ns_exists(name):
    return os.path.exists("/run/netns/" + name)


def topology_up():
    for name in (NS_C, NS_S):
        if ns_exists(name):
            raise RuntimeError("own-prefix netns already exists: " + name)
    run(["ip", "netns", "add", NS_C])
    try:
        run(["ip", "netns", "add", NS_S])
        run(["ip", "link", "add", VC, "type", "veth", "peer", "name", VS])
        run(["ip", "link", "set", VC, "netns", NS_C])
        run(["ip", "link", "set", VS, "netns", NS_S])
        for ns, veth, vaddr in ((NS_C, VC, V_C), (NS_S, VS, V_S)):
            run(["ip", "-n", ns, "link", "set", "lo", "up"])
            run(["ip", "-n", ns, "addr", "add", vaddr + "/30", "dev", veth])
            run(["ip", "-n", ns, "link", "set", veth, "up"])
            run(ns_cmd(ns, ["sysctl", "-qw", "net.ipv4.ip_forward=1",
                            "net.ipv4.ip_nonlocal_bind=1",
                            "net.ipv4.conf.all.rp_filter=0",
                            "net.ipv4.conf.default.rp_filter=0",
                            "net.ipv4.conf.all.accept_local=1",
                            "net.ipv6.conf.all.forwarding=1"]))
        # cover HTTPS request must be seen by the server as the raw client source address (bootstrap token IP binding)
        run(ns_cmd(NS_C, ["iptables", "-t", "nat", "-A", "POSTROUTING", "-p", "tcp", "-d", S_ADDR,
                         "--dport", str(COVER_PORT), "-j", "SNAT", "--to-source", C_ADDR]))
        # appearance TUNs
        run(["ip", "-n", NS_C, "tuntap", "add", "dev", RAWC, "mode", "tun"])
        run(["ip", "-n", NS_S, "tuntap", "add", "dev", RAWS, "mode", "tun"])
        for ns, dev in ((NS_C, RAWC), (NS_S, RAWS)):
            run(["ip", "-n", ns, "link", "set", dev, "up", "mtu", "1500"])
            run(ns_cmd(ns, ["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % dev]))
        # client raw routing: provider reads packets routed out pft-craw; packets to server go via veth
        run(["ip", "-n", NS_C, "route", "add", C_ADDR + "/32", "dev", RAWC])
        run(["ip", "-n", NS_C, "route", "add", S_ADDR + "/32", "via", V_S, "dev", VC])
        # server: bind address is local (lo) for StreamCore/TLS/cover; raw port diverted to TUN
        run(["ip", "-n", NS_S, "addr", "add", S_ADDR + "/32", "dev", "lo"])
        run(["ip", "-n", NS_S, "addr", "add", T4 + "/32", "dev", "lo"])
        run(["ip", "-n", NS_S, "-6", "addr", "add", T6 + "/128", "dev", "lo", "nodad"])
        run(["ip", "-n", NS_S, "route", "add", C_ADDR + "/32", "via", V_C, "dev", VS])
        run(["ip", "-n", NS_S, "route", "add", S_ADDR + "/32", "dev", RAWS, "table", "100"])
        run(["ip", "-n", NS_S, "rule", "del", "pref", "0"])
        run(["ip", "-n", NS_S, "rule", "add", "pref", "10", "ipproto", "tcp", "dport", str(RAW_PORT), "lookup", "100"])
        run(["ip", "-n", NS_S, "rule", "add", "pref", "20", "lookup", "local"])
    except Exception:
        topology_down(quiet=True)
        raise


def topology_down(quiet=False):
    for name in (NS_C, NS_S):
        if ns_exists(name):
            p = run(["ip", "netns", "del", name], check=False)
            if not quiet and p.returncode != 0:
                raise RuntimeError("failed to delete own netns %s: %s" % (name, p.stderr))


def apply_cell(loss_pct, rtt_ms, rate_mbit=100, limit=700):
    for ns, dev in ((NS_C, VC), (NS_S, VS)):
        run(ns_cmd(ns, ["tc", "qdisc", "del", "dev", dev, "root"]), check=False)
    if loss_pct is None:  # unshaped smoke
        return
    half = rtt_ms / 2.0
    half_text = ("%gms" % half)
    run(ns_cmd(NS_C, ["tc", "qdisc", "replace", "dev", VC, "root", "netem", "delay", half_text,
                      "rate", "%dmbit" % rate_mbit, "limit", str(limit), "loss", "%g%%" % loss_pct]))
    run(ns_cmd(NS_S, ["tc", "qdisc", "replace", "dev", VS, "root", "netem", "delay", half_text,
                      "rate", "%dmbit" % rate_mbit, "limit", str(limit)]))


def topology_evidence(path):
    lines = []
    for ns in (NS_C, NS_S):
        for cmd in (["ip", "addr", "show"], ["ip", "route", "show"], ["ip", "route", "show", "table", "100"],
                    ["ip", "-6", "addr", "show"], ["ip", "rule", "show"]):
            p = run(ns_cmd(ns, cmd), check=False)
            lines.append("### %s %s\n%s%s" % (ns, " ".join(cmd), p.stdout, p.stderr))
    for ns, dev in ((NS_C, VC), (NS_S, VS)):
        p = run(ns_cmd(ns, ["tc", "-s", "qdisc", "show", "dev", dev]), check=False)
        lines.append("### %s tc %s\n%s%s" % (ns, dev, p.stdout, p.stderr))
    with open(path, "w") as f:
        f.write("\n".join(lines))


# ---------------- target echo services (server ns) ----------------
def target_services():
    ready = threading.Event()

    def handle_bulk(conn):
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            f = conn.makefile("rb")
            header = f.readline(256).decode().strip()
            parts = header.split()
            if len(parts) != 3 or parts[0] != "BULK":
                msg = b"ERR bad-header\n"
                conn.sendall(msg)
                return
            warmup, measured = int(parts[1]), int(parts[2])
            h = hashlib.sha256()
            total = 0
            t_start = time.monotonic()
            def consume(n):
                nonlocal total
                left = n
                while left > 0:
                    d = f.read(min(262144, left))
                    if not d:
                        raise EOFError("short read")
                    h.update(d); total += len(d); left -= len(d)
            consume(warmup)
            conn.sendall(b"W\n")
            t_m = time.monotonic()
            consume(measured)
            t_end = time.monotonic()
            conn.sendall(("OK %d %s\n" % (total, h.hexdigest())).encode())
            with open(D + "/results/target-events.jsonl", "a") as log:
                log.write(json.dumps({"event": "bulk", "warmup": warmup, "measured": measured,
                                      "bytes": total, "sha256": h.hexdigest(),
                                      "recv_warmup_s": t_m - t_start, "recv_measured_s": t_end - t_m}) + "\n")
        except Exception as e:
            with open(D + "/results/target-events.jsonl", "a") as log:
                log.write(json.dumps({"event": "bulk_error", "error": repr(e)}) + "\n")
        finally:
            try: conn.close()
            except Exception: pass

    def bulk_loop():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((T4, TCP_BULK_PORT)); srv.listen(32)
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle_bulk, args=(conn,), daemon=True).start()

    def echo_loop():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((T4, TCP_ECHO_PORT)); srv.listen(64)
        def handle(c):
            try:
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
            except Exception: pass
            finally:
                try: c.close()
                except Exception: pass
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    def udp_loop():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
        s.bind((T4, UDP_ECHO_PORT))
        while True:
            d, a = s.recvfrom(65535)
            s.sendto(d, a)

    threading.Thread(target=bulk_loop, daemon=True).start()
    threading.Thread(target=echo_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()
    print("TARGET_READY", flush=True)
    while True:
        time.sleep(3600)


# ---------------- client probes ----------------
def checksum16(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def percentile(sorted_values, pct):
    if not sorted_values:
        return None
    k = (len(sorted_values) - 1) * pct / 100.0
    lo = int(k); hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def stats_of(rtts_ms):
    if not rtts_ms:
        return {"min": None, "p50": None, "p95": None, "max": None}
    s = sorted(rtts_ms)
    return {"min": round(s[0], 3), "p50": round(percentile(s, 50), 3),
            "p95": round(percentile(s, 95), 3), "max": round(s[-1], 3), "count": len(s)}


def probe_tcp_bulk(host, port, warmup, size, timeout):
    chunk = 65536
    block = hashlib.sha256(b"lingran-perf-tun-bulk-v1").digest() * (chunk // 32)
    h = hashlib.sha256()
    s = socket.create_connection((host, port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    try:
        s.sendall(("BULK %d %d\n" % (warmup, size)).encode())
        sent = 0
        while sent < warmup:
            n = min(chunk, warmup - sent)
            data = block if n == chunk else block[:n]
            s.sendall(data); h.update(data); sent += n
        f = s.makefile("rb")
        line = f.readline(64)
        if line != b"W\n":
            raise RuntimeError("bulk warmup ack invalid: %r" % line)
        t0 = time.monotonic()
        sent = 0
        while sent < size:
            n = min(chunk, size - sent)
            data = block if n == chunk else block[:n]
            s.sendall(data); h.update(data); sent += n
        t_sent = time.monotonic()
        line = f.readline(256).decode().strip()
        t1 = time.monotonic()
        if not line.startswith("OK "):
            raise RuntimeError("bulk final ack invalid: %r" % line)
        parts = line.split()
        srv_bytes = int(parts[1]); srv_sha = parts[2].lower()
        elapsed = t1 - t0
        local_sha = h.hexdigest()
        return {"bytes_warmup": warmup, "bytes_measured": size, "elapsed_s": round(elapsed, 4),
                "send_elapsed_s": round(t_sent - t0, 4),
                "server_bytes": srv_bytes, "server_sha256": srv_sha, "client_sha256": local_sha,
                "sha256_match": srv_sha == local_sha, "exact_bytes": srv_bytes == warmup + size,
                "goodput_mbps": round(size * 8 / elapsed / 1e6, 3) if elapsed > 0 else None}
    finally:
        try: s.close()
        except Exception: pass


def probe_tcp_ping(host, port, count, size, timeout):
    s = socket.create_connection((host, port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    rtts = []; failures = 0
    try:
        for i in range(count + 5):
            msg = struct.pack("!Q", i) + bytes([(i * 17 + j) & 0xff for j in range(max(0, size - 8))])
            t0 = time.monotonic()
            try:
                s.sendall(msg)
                got = b""
                while len(got) < len(msg):
                    d = s.recv(len(msg) - len(got))
                    if not d:
                        raise RuntimeError("echo closed")
                    got += d
                rtt = (time.monotonic() - t0) * 1000.0
                if got != msg:
                    raise RuntimeError("echo payload mismatch")
                if i >= 5:
                    rtts.append(rtt)
            except Exception:
                failures += 1
                break
        return {"iterations": count, "size": size, "failures": failures,
                "latency_ms": stats_of(rtts)}
    finally:
        try: s.close()
        except Exception: pass


def probe_udp(host, port, count, size, timeout, warmup=5, rate_mbps=0.0):
    if size < 8:
        raise ValueError("size must be >= 8")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
    s.setblocking(False)
    s.connect((host, port))
    def payload_for(seq):
        body = bytes([(seq * 31 + i) & 0xff for i in range(size - 8)])
        return struct.pack("!Q", seq) + body
    # warmup: establish the UDP/ICMP association and wait until at least one warmup reply
    # has arrived; otherwise measured packets would be queued behind association setup.
    w_start = time.monotonic()
    w_deadline = w_start + 8.0
    warmup_received = 0
    for i in range(1, warmup + 1):
        try: s.send(payload_for(900000 + i))
        except BlockingIOError: pass
    while time.monotonic() < w_deadline and warmup_received == 0:
        r, _, _ = select.select([s], [], [], 0.05)
        if r:
            try:
                d = s.recv(65535)
            except BlockingIOError:
                continue
            if len(d) >= 8:
                seq_w = struct.unpack("!Q", d[:8])[0]
                if 900001 <= seq_w <= 900000 + warmup:
                    warmup_received += 1
    drain_until = time.monotonic() + 0.05
    while time.monotonic() < drain_until:
        r, _, _ = select.select([s], [], [], 0.01)
        if not r: break
        try: s.recv(65535)
        except BlockingIOError: break
    warmup_wait_s = round(time.monotonic() - w_start, 4)
    sent_times = {}
    received = {}
    bad_payload = 0
    t_first = None; t_last_send = None; t_last_reply = None
    sent = 0; seq = 0
    gap = (size * 8.0 / (rate_mbps * 1e6)) if rate_mbps and rate_mbps > 0 else 0.0
    next_send = None
    deadline = time.monotonic() + max(30.0, count * max(gap, 0.0005) + timeout + 15.0)
    while (sent < count or len(received) < sent) and time.monotonic() < deadline:
        now = time.monotonic()
        if sent < count and (gap == 0.0 or next_send is None or now >= next_send):
            budget = 1 if gap > 0 else 16
            for _ in range(budget):
                if sent >= count: break
                seq += 1
                try:
                    s.send(payload_for(seq))
                except BlockingIOError:
                    seq -= 1
                    break
                except OSError:
                    seq -= 1
                    break
                ts = time.monotonic()
                if t_first is None:
                    t_first = ts
                    if gap > 0: next_send = ts
                sent_times[seq] = ts; t_last_send = ts; sent += 1
                if gap > 0:
                    next_send = (next_send if next_send is not None else ts) + gap
        if sent < count and gap > 0 and next_send is not None:
            timeout_sel = max(0.0, min(0.01, next_send - time.monotonic()))
        else:
            timeout_sel = 0.0 if sent < count else 0.01
        r, _, _ = select.select([s], [], [], timeout_sel)
        while r:
            try:
                d = s.recv(65535)
            except BlockingIOError:
                break
            now2 = time.monotonic()
            if len(d) < 8:
                continue
            rseq = struct.unpack("!Q", d[:8])[0]
            if rseq in sent_times and rseq not in received:
                if d != payload_for(rseq):
                    bad_payload += 1
                received[rseq] = (now2 - sent_times[rseq]) * 1000.0
                t_last_reply = now2
            r, _, _ = select.select([s], [], [], 0.0)
        if sent >= count and len(received) >= sent:
            break
        if sent >= count and t_last_send is not None and time.monotonic() > t_last_send + timeout:
            break
    s.close()
    rtts = list(received.values())
    lost = sent - len(received)
    elapsed = (t_last_reply - t_first) if (t_last_reply and t_first) else 0.0
    return {"datagrams_sent": sent, "datagrams_received": len(received), "lost": lost,
            "loss_pct": round(100.0 * lost / sent, 2) if sent else None,
            "payload_size": size, "bad_payload": bad_payload, "rate_mbps": rate_mbps or None,
            "warmup_received": warmup_received, "warmup_wait_s": warmup_wait_s,
            "send_elapsed_s": round((t_last_send - t_first), 4) if (t_last_send and t_first) else None,
            "delivery_elapsed_s": round(elapsed, 4),
            "offered_mbps": round(sent * size * 8 / max(1e-9, (t_last_send - t_first)) / 1e6, 2) if (t_last_send and t_first and t_last_send > t_first) else None,
            "goodput_mbps": round(len(received) * size * 8 / elapsed / 1e6, 3) if elapsed > 0 else 0.0,
            "latency_ms": stats_of(rtts)}

def probe_icmp(host, family, count, size, interval_ms, timeout_ms):
    ident = os.getpid() & 0xffff
    if family == 4:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        dst = (host, 0)
    else:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        dst = (host, 0, 0, 0)
    sock.setblocking(False)
    def build(seq):
        icmp_type = 8 if family == 4 else 128
        body = bytes([(seq * 13 + i) & 0xff for i in range(size)])
        hdr = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq)
        pkt = hdr + body
        if family == 4:
            ck = checksum16(pkt)
            pkt = struct.pack("!BBHHH", icmp_type, 0, ck, ident, seq) + body
        return pkt
    sent_times = {}; rtts = []; received = set(); bad = 0
    sent = 0; next_send = time.monotonic(); t_first = None; t_last_reply = None; t_last_send = None
    deadline = time.monotonic() + count * interval_ms / 1000.0 + timeout_ms / 1000.0 + 20.0
    while (sent < count or len(received) < len(sent_times)) and time.monotonic() < deadline:
        now = time.monotonic()
        if sent < count and now >= next_send:
            seq = sent + 1
            try:
                sock.sendto(build(seq), dst)
            except BlockingIOError:
                pass
            except OSError:
                pass
            else:
                ts = time.monotonic()
                if t_first is None: t_first = ts
                sent_times[seq] = ts; t_last_send = ts; sent += 1
                next_send = ts + interval_ms / 1000.0
        wait = 0.005
        if sent < count:
            wait = max(0.0, min(0.01, next_send - time.monotonic()))
        r, _, _ = select.select([sock], [], [], wait)
        while r:
            try:
                data, addr = sock.recvfrom(65535)
            except BlockingIOError:
                break
            now2 = time.monotonic()
            if family == 4:
                if len(data) < 28: 
                    r = []
                    continue
                ihl = (data[0] & 0x0f) * 4
                icmp = data[ihl:]
                src = addr[0]
                want_type = 0
            else:
                icmp = data
                src = addr[0]
                want_type = 129
            if len(icmp) >= 8:
                typ, code, ck, rid, rseq = struct.unpack("!BBHHH", icmp[:8])
                if typ == want_type and rid == ident and rseq in sent_times and rseq not in received and src == host:
                    if len(icmp) - 8 != size or icmp[8:] != build(rseq)[8:]:
                        bad += 1
                    received.add(rseq)
                    rtts.append((now2 - sent_times[rseq]) * 1000.0)
                    t_last_reply = now2
            r, _, _ = select.select([sock], [], [], 0.0)
        if sent >= count and len(received) >= len(sent_times):
            break
        if sent >= count and t_last_send is not None and time.monotonic() > t_last_send + timeout_ms / 1000.0:
            break
    sock.close()
    lost = sent - len(received)
    elapsed = (t_last_reply - t_first) if (t_last_reply and t_first) else 0.0
    return {"family": family, "target": host, "requests_sent": sent, "replies_received": len(received),
            "lost": lost, "loss_pct": round(100.0 * lost / sent, 2) if sent else None,
            "payload_size": size, "bad_payload": bad,
            "delivery_elapsed_s": round(elapsed, 4),
            "goodput_mbps": round(len(received) * size * 8 / elapsed / 1e6, 3) if elapsed > 0 else 0.0,
            "latency_ms": stats_of(rtts)}


def probe_main(argv):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="kind", required=True)
    b = sub.add_parser("tcp-bulk"); b.add_argument("--host", default=T4); b.add_argument("--port", type=int, default=TCP_BULK_PORT)
    b.add_argument("--warmup", type=int, default=262144); b.add_argument("--size", type=int, default=1048576); b.add_argument("--timeout", type=float, default=120)
    p = sub.add_parser("tcp-ping"); p.add_argument("--host", default=T4); p.add_argument("--port", type=int, default=TCP_ECHO_PORT)
    p.add_argument("--count", type=int, default=30); p.add_argument("--size", type=int, default=64); p.add_argument("--timeout", type=float, default=30)
    u = sub.add_parser("udp-echo"); u.add_argument("--host", default=T4); u.add_argument("--port", type=int, default=UDP_ECHO_PORT)
    u.add_argument("--count", type=int, default=50); u.add_argument("--size", type=int, default=1200); u.add_argument("--timeout", type=float, default=5)
    u.add_argument("--rate-mbps", type=float, default=0.0)
    i = sub.add_parser("icmp"); i.add_argument("--host", default=T4); i.add_argument("--family", type=int, default=4)
    i.add_argument("--count", type=int, default=10); i.add_argument("--size", type=int, default=56)
    i.add_argument("--interval-ms", type=float, default=50); i.add_argument("--timeout-ms", type=float, default=2000)
    a = ap.parse_args(argv)
    try:
        if a.kind == "tcp-bulk": res = probe_tcp_bulk(a.host, a.port, a.warmup, a.size, a.timeout)
        elif a.kind == "tcp-ping": res = probe_tcp_ping(a.host, a.port, a.count, a.size, a.timeout)
        elif a.kind == "udp-echo": res = probe_udp(a.host, a.port, a.count, a.size, a.timeout, rate_mbps=a.rate_mbps)
        else: res = probe_icmp(a.host, a.family, a.count, a.size, a.interval_ms, a.timeout_ms)
        print("RESULT " + json.dumps(res))
        return 0
    except Exception as e:
        print("PROBE_ERROR " + json.dumps({"error": repr(e), "trace": traceback.format_exc()}))
        return 1


def run_probe(args, timeout=180):
    p = run(ns_cmd(NS_C, [sys.executable, SCRIPT, "_probe"] + args), check=False, timeout=timeout)
    out = (p.stdout or "").strip()
    res = None
    for line in out.splitlines():
        if line.startswith("RESULT "):
            res = json.loads(line[len("RESULT "):])
        elif line.startswith("PROBE_ERROR "):
            res = {"error": json.loads(line[len("PROBE_ERROR "):])}
    if res is None:
        res = {"error": "no result", "rc": p.returncode, "stdout": out[-2000:], "stderr": (p.stderr or "")[-2000:]}
    elif p.returncode != 0:
        res["rc"] = p.returncode
    return res


def parse_config_check(env):
    p = run([DOTNET, D + "/server/Lingran.ServerHost.dll", "check-config", "--config", D + "/server.json",
             "--allow-external-certificate-files"], env=env, check=False)
    return {"rc": p.returncode, "stdout": p.stdout[-6000:], "stderr": p.stderr[-4000:]}


def merge_delta(before, after):
    out = {}
    for label, b in before.items():
        a = after.get(label, {})
        out[label] = {k: a.get(k, 0) - b.get(k, 0) for k in b}
    return out


def run_cell_py(cell_name, loss, rtt, smoke, results_dir, combo_timeout=240):
    cell_dir = os.path.join(results_dir, cell_name)
    os.makedirs(cell_dir, exist_ok=True)
    apply_cell(loss, rtt)
    topology_evidence(os.path.join(cell_dir, "topology.txt"))
    env = dotnet_env({
        "LINGRAN_FASTTCP_ADMISSION_KEY": read_text(D + "/admission.key").strip(),
        "LINGRAN_TOKEN": read_text(D + "/token.txt").strip(),
    })
    target = None; server = None; client = None
    cell_result = {"cell": cell_name, "loss_pct": loss, "rtt_ms": rtt, "rate_mbit": None if smoke else 100,
                   "limit": None if smoke else 700, "carriers": {}}
    try:
        # target echo services in server ns
        tlog = open(cell_dir + "/target.log", "w")
        target_env = os.environ.copy()
        target = subprocess.Popen(ns_cmd(NS_S, [sys.executable, SCRIPT, "_target"]), stdout=tlog, stderr=subprocess.STDOUT)
        wait_for_line(cell_dir + "/target.log", "TARGET_READY", target, timeout=20)
        # server
        slog = open(cell_dir + "/server.log", "w"); serr = open(cell_dir + "/server.err.log", "w")
        server = subprocess.Popen(ns_cmd(NS_S, [DOTNET, D + "/server/Lingran.ServerHost.dll", "serve",
                                               "--config", D + "/server.json", "--allow-external-certificate-files"]),
                                  stdout=slog, stderr=serr, env=env, cwd=D)
        wait_for_line(cell_dir + "/server.log", "serve: listening", server, timeout=60)
        time.sleep(0.5)
        server_log = read_text(cell_dir + "/server.log")
        cell_result["server_log_excerpt"] = server_log
        cell_result["server_raw_line"] = [l for l in server_log.splitlines() if "fasttcp-raw" in l.lower() or "fasttcp-bootstrap" in l.lower()]
        if not any("fasttcp-raw" in l.lower() for l in server_log.splitlines()):
            raise RuntimeError("server log has no fasttcp-raw line (raw not enabled):\n" + server_log[-3000:])

        for carrier, cfg, expected in (("streamcore", "client-streamcore.json", "StreamCore"),
                                       ("raw", "client-raw.json", "FastTCP raw"),
                                       ("tlstcp", "client-tlstcp.json", "TLS-TCP")):
            combo = {"carrier": carrier, "expected_carrier": expected}
            cdir = os.path.join(cell_dir, carrier)
            os.makedirs(cdir, exist_ok=True)
            client = None
            try:
                cenv = dict(env)
                state_dir = D + "/run/tunstate-%s-%s-%d" % (cell_name.replace("/", "_"), carrier, int(time.time()))
                os.makedirs(state_dir, exist_ok=True)
                clog_path = cdir + "/client.log"; cerr_path = cdir + "/client.err.log"
                clog = open(clog_path, "w"); cerr = open(cerr_path, "w")
                client = subprocess.Popen(ns_cmd(NS_C, [DOTNET, D + "/cli/lingran.dll", "run",
                                                       "--config", D + "/config/" + cfg,
                                                       "--trust-root", D + "/pki/ca.pem",
                                                       "--tun-state-dir", state_dir]),
                                          stdout=clog, stderr=cerr, env=cenv, cwd=D)
                wait_for_line(clog_path, "tun: ready", client, timeout=60)
                time.sleep(0.8)
                ctext = read_text(clog_path)
                combo["client_startup"] = ctext
                carrier_lines = [l for l in ctext.splitlines() if l.startswith("carrier:")]
                exit_lines = [l for l in ctext.splitlines() if l.startswith("exit:")]
                combo["carrier_line"] = carrier_lines[-1] if carrier_lines else None
                combo["exit_lines"] = exit_lines
                combo["tun_ready_line"] = [l for l in ctext.splitlines() if l.startswith("tun: ready")]
                combo["dataplane_line"] = [l for l in ctext.splitlines() if l.startswith("tun:") and "dataplane" in l.lower()]
                combo["configured_carrier"] = [l for l in ctext.splitlines() if "carrier" in l.lower() and "configured" in l.lower()]
                if not carrier_lines or carrier_lines[-1].strip() != "carrier: " + expected:
                    raise RuntimeError("unexpected carrier line: %r (expected %s); log:\n%s" % (
                        carrier_lines, expected, ctext[-3000:]))
                # baselines
                cpu_c0 = read_stat_cpu(client.pid); cpu_s0 = read_stat_cpu(server.pid)
                cnt0 = snapshot_counters()
                qd_c0 = qdisc_snapshot(NS_C, VC); qd_s0 = qdisc_snapshot(NS_S, VS)
                probes = {}
                if smoke:
                    probes["tcp_bulk"] = run_probe(["tcp-bulk", "--warmup", "262144", "--size", "1048576", "--timeout", "120"])
                    probes["tcp_ping"] = run_probe(["tcp-ping", "--count", "30", "--size", "64", "--timeout", "30"])
                    probes["udp_echo"] = run_probe(["udp-echo", "--count", "50", "--size", "1200", "--timeout", "5"])
                    probes["icmp_v4"] = run_probe(["icmp", "--host", T4, "--family", "4", "--count", "10", "--size", "56"])
                    probes["icmp_v6"] = run_probe(["icmp", "--host", T6, "--family", "6", "--count", "10", "--size", "56"])
                else:
                    probes["tcp_bulk"] = run_probe(["tcp-bulk", "--warmup", "2097152", "--size", "8388608", "--timeout", "180"], timeout=combo_timeout)
                    probes["tcp_ping"] = run_probe(["tcp-ping", "--count", "60", "--size", "64", "--timeout", "60"], timeout=combo_timeout)
                    probes["udp_echo"] = run_probe(["udp-echo", "--count", "2000", "--size", "1200", "--rate-mbps", "20", "--timeout", "5"], timeout=combo_timeout)
                    probes["icmp_v4"] = run_probe(["icmp", "--host", T4, "--family", "4", "--count", "80", "--size", "1200",
                                                    "--interval-ms", "50", "--timeout-ms", "2500"], timeout=combo_timeout)
                    probes["icmp_v6"] = run_probe(["icmp", "--host", T6, "--family", "6", "--count", "80", "--size", "1200",
                                                    "--interval-ms", "50", "--timeout-ms", "2500"], timeout=combo_timeout)
                # let queues drain before reading counters
                time.sleep(0.5)
                cpu_c1 = read_stat_cpu(client.pid); cpu_s1 = read_stat_cpu(server.pid)
                cnt1 = snapshot_counters()
                qd_c1 = qdisc_snapshot(NS_C, VC); qd_s1 = qdisc_snapshot(NS_S, VS)
                combo["probes"] = probes
                combo["cpu_s"] = {"client": round(cpu_c1 - cpu_c0, 3) if cpu_c0 is not None and cpu_c1 is not None else None,
                                  "server": round(cpu_s1 - cpu_s0, 3) if cpu_s0 is not None and cpu_s1 is not None else None}
                combo["counter_delta"] = merge_delta(cnt0, cnt1)
                combo["qdisc"] = {"client": qd_c1, "server": qd_s1,
                                  "client_delta": {k: qd_c1["parsed"][k] - qd_c0["parsed"][k] for k in qd_c0["parsed"]},
                                  "server_delta": {k: qd_s1["parsed"][k] - qd_s0["parsed"][k] for k in qd_s0["parsed"]}}
                # persist check scripts
                with open(cdir + "/probes.json", "w") as f:
                    json.dump(probes, f, indent=2)
                # assess success
                ok = True
                errs = []
                tb = probes.get("tcp_bulk", {})
                if not (tb.get("sha256_match") and tb.get("exact_bytes") and (tb.get("goodput_mbps") or 0) > 0):
                    ok = False; errs.append("tcp_bulk")
                tp = probes.get("tcp_ping", {})
                if tp.get("failures") != 0 or not (tp.get("latency_ms") or {}).get("count"):
                    ok = False; errs.append("tcp_ping")
                ue = probes.get("udp_echo", {})
                if smoke:
                    if ue.get("lost") != 0 or ue.get("bad_payload") != 0:
                        ok = False; errs.append("udp_echo")
                else:
                    if (ue.get("datagrams_received") or 0) <= 0 or ue.get("bad_payload") != 0:
                        ok = False; errs.append("udp_echo")
                for key in ["icmp_v4", "icmp_v6"]:
                    ic = probes.get(key, {})
                    if (ic.get("replies_received") or 0) <= 0 or ic.get("bad_payload") != 0:
                        ok = False; errs.append(key)
                    if smoke and ic.get("lost") != 0:
                        ok = False; errs.append(key + "_lost")
                combo["ok"] = ok; combo["errors"] = errs
            except Exception as e:
                combo["ok"] = False
                combo["error"] = str(e)
                combo["client_log_tail"] = read_text(cdir + "/client.log")[-3000:]
                combo["client_err_tail"] = read_text(cdir + "/client.err.log")[-3000:]
            finally:
                if client is not None:
                    if client.poll() is None:
                        try: client.send_signal(signal.SIGINT)
                        except Exception: pass
                        try: client.wait(timeout=20)
                        except subprocess.TimeoutExpired:
                            client.kill(); client.wait(timeout=10)
                    combo["client_exit_code"] = client.returncode
                combo["client_log_tail_final"] = read_text(cdir + "/client.log")[-4000:]
                combo["client_err_tail_final"] = read_text(cdir + "/client.err.log")[-4000:]
                # wait for graceful TUN rollback
                time.sleep(0.6)
                rules = run(ns_cmd(NS_C, ["ip", "rule", "show"]), check=False).stdout or ""
                combo["client_rules_after"] = rules
                cel = read_text(cdir + "/client.log")
                combo["stopped_cleanly"] = "run: stopped" in cel
            cell_result["carriers"][carrier] = combo
            print("CELL %s CARRIER %s ok=%s" % (cell_name, carrier, combo.get("ok")), flush=True)
    except Exception as e:
        cell_result["error"] = str(e)
        cell_result["server_log_tail"] = read_text(cell_dir + "/server.log")[-4000:]
        cell_result["server_err_tail"] = read_text(cell_dir + "/server.err.log")[-3000:]
    finally:
        if server is not None:
            if server.poll() is None:
                try: server.send_signal(signal.SIGINT)
                except Exception: pass
                try: server.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    server.kill(); server.wait(timeout=5)
            cell_result["server_exit_code"] = server.returncode
        if target is not None:
            if target.poll() is None:
                target.terminate()
                try: target.wait(timeout=5)
                except subprocess.TimeoutExpired: target.kill()
        cell_result["server_log_tail_final"] = read_text(cell_dir + "/server.log")[-5000:]
        cell_result["server_err_tail_final"] = read_text(cell_dir + "/server.err.log")[-4000:]
    return cell_result


def cmd_setup(argv):
    setup_files()
    env = dotnet_env({"LINGRAN_FASTTCP_ADMISSION_KEY": read_text(D + "/admission.key").strip(),
                      "LINGRAN_TOKEN": read_text(D + "/token.txt").strip()})
    chk = parse_config_check(env)
    with open(D + "/check-config.json", "w") as f:
        json.dump(chk, f, indent=2)
    p = run([DOTNET, D + "/cli/lingran.dll", "check-config", "--config", D + "/config/client-raw.json",
             "--trust-root", D + "/pki/ca.pem", "--check-secrets"], env=env, check=False)
    print("SERVER_CHECK rc=%s" % chk["rc"])
    print(chk["stdout"][-3000:])
    print(chk["stderr"][-2000:])
    print("CLIENT_RAW_CHECK rc=%s\n%s\n%s" % (p.returncode, p.stdout[-3000:], p.stderr[-2000:]))
    return 0 if chk["rc"] == 0 and p.returncode == 0 else 1


def cmd_all(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cells", default="smoke,1/20,5/120")
    ap.add_argument("--max-seconds", type=float, default=0)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)
    setup_files()
    env = dotnet_env({"LINGRAN_FASTTCP_ADMISSION_KEY": read_text(D + "/admission.key").strip(),
                      "LINGRAN_TOKEN": read_text(D + "/token.txt").strip()})
    chk = parse_config_check(env)
    with open(D + "/check-config.json", "w") as f:
        json.dump(chk, f, indent=2)
    print("SERVER_CHECK rc=%s" % chk["rc"])
    if chk["rc"] != 0:
        print(chk["stdout"][-3000:]); print(chk["stderr"][-3000:])
        return 1
    results_dir = D + "/results"
    os.makedirs(results_dir, exist_ok=True)
    start = time.time()
    summary = []
    topology_up()
    try:
        for cell in a.cells.split(","):
            cell = cell.strip()
            if not cell: continue
            if cell == "smoke":
                name, loss, rtt, smoke = "smoke", None, None, True
            else:
                loss_s, rtt_s = cell.split("/")
                name, loss, rtt, smoke = "%s-pct-%sms" % (loss_s, rtt_s), float(loss_s), float(rtt_s), False
            if a.max_seconds and time.time() - start > a.max_seconds:
                print("TIME_BUDGET_REACHED before", cell); break
            res = run_cell_py(name, loss, rtt, smoke, results_dir)
            summary.append(res)
            with open(results_dir + "/summary-%s.json" % name, "w") as f:
                json.dump(res, f, indent=2)
            print("CELL_DONE %s" % name, flush=True)
    finally:
        if not a.keep:
            topology_down(quiet=True)
        else:
            apply_cell(None, None, 0, 0) if False else None
    with open(results_dir + "/summary-all.json", "w") as f:
        json.dump(summary, f, indent=2)
    print("ALL_DONE cells=%d elapsed_s=%.1f" % (len(summary), time.time() - start))
    return 0


def cmd_target(argv):
    target_services()
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup")
    sub.add_parser("up")
    sub.add_parser("down")
    sub.add_parser("target")
    sub.add_parser("probeall")
    a = ap.parse_args()
    if a.cmd == "setup": return cmd_setup([])
    if a.cmd == "up":
        topology_up(); print("TOPOLOGY_UP"); return 0
    if a.cmd == "down":
        topology_down(); print("TOPOLOGY_DOWN"); return 0
    if a.cmd == "target": return cmd_target([])


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "_probe":
        sys.exit(probe_main(sys.argv[2:]))
    if len(sys.argv) >= 2 and sys.argv[1] == "_target":
        sys.exit(cmd_target([]))
    if len(sys.argv) >= 2 and sys.argv[1] == "all":
        sys.exit(cmd_all(sys.argv[2:]))
    main()
