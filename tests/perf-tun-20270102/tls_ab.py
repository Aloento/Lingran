# TLS-TCP UDP A/B diagnostic on A1 (5% loss / 120ms RTT, TLS-TCP carrier only, paced UDP 10/20/40 Mbps).
# Usage: sudo -n env [ENV=VALUE ...] /usr/bin/python3 tls_ab.py <case-name> [rates_csv]
#   baseline:  /usr/bin/python3 tls_ab.py baseline 10,20,40
#   KTLS off:  env LINGRAN_TLS_TCP_KTLS=0 /usr/bin/python3 tls_ab.py ktls0 10,20,40
#   backend:   env LINGRAN_TLS_TCP_TLS_BACKEND=platform /usr/bin/python3 tls_ab.py platform 10,20,40
#   mux batch: env LINGRAN_TLS_TCP_MUX_BATCH_RECORDS=4 /usr/bin/python3 tls_ab.py batch4 10,20,40
# Inherited env applies to both ServerHost and CLI; results go to D/results/tls-ab/<case>/ (records.json incl. ss -tin).
import json, os, signal, subprocess, sys, threading, time
sys.path.insert(0, "/home/ubuntu/perf-tun-20270102")
import perf_lab as pl
D = pl.D
case = sys.argv[1] if len(sys.argv) > 1 else "baseline"
rates = [float(x) for x in (sys.argv[2].split(",") if len(sys.argv) > 2 else ["10","20","40"])]
out_dir = D + "/results/tls-ab/" + case
os.makedirs(out_dir, exist_ok=True)
env = pl.dotnet_env({"LINGRAN_FASTTCP_ADMISSION_KEY": pl.read_text(D + "/admission.key").strip(),
                     "LINGRAN_TOKEN": pl.read_text(D + "/token.txt").strip()})
rec_env = {k: v for k, v in os.environ.items() if k.startswith("LINGRAN_TLS_TCP_")}
records = []
pl.topology_up()
target = server = client = None
try:
    pl.apply_cell(5, 120)
    tlog = open(out_dir + "/target.log", "w")
    target = subprocess.Popen(pl.ns_cmd(pl.NS_S, [sys.executable, pl.SCRIPT, "_target"]), stdout=tlog, stderr=subprocess.STDOUT)
    pl.wait_for_line(out_dir + "/target.log", "TARGET_READY", target, timeout=20)
    slog = open(out_dir + "/server.log", "w"); serr = open(out_dir + "/server.err.log", "w")
    server = subprocess.Popen(pl.ns_cmd(pl.NS_S, [pl.DOTNET, D + "/server/Lingran.ServerHost.dll", "serve",
                                           "--config", D + "/server.json", "--allow-external-certificate-files"]),
                              stdout=slog, stderr=serr, env=env, cwd=D)
    pl.wait_for_line(out_dir + "/server.log", "serve: listening", server, timeout=60)
    time.sleep(0.5)
    clog = open(out_dir + "/client.log", "w"); cerr = open(out_dir + "/client.err.log", "w")
    state_dir = D + "/run/tunstate-tlsab-" + case
    os.makedirs(state_dir, exist_ok=True)
    client = subprocess.Popen(pl.ns_cmd(pl.NS_C, [pl.DOTNET, D + "/cli/lingran.dll", "run", "--config", D + "/config/client-tlstcp.json",
                                                  "--trust-root", D + "/pki/ca.pem", "--tun-state-dir", state_dir]),
                              stdout=clog, stderr=cerr, env=env, cwd=D)
    pl.wait_for_line(out_dir + "/client.log", "tun: ready", client, timeout=60)
    time.sleep(0.8)
    ctext = pl.read_text(out_dir + "/client.log")
    assert "carrier: TLS-TCP" in ctext, ctext
    ccerr = pl.read_text(out_dir + "/client.err.log"); serr_txt = pl.read_text(out_dir + "/server.err.log")
    cc = pl.run(pl.ns_cmd(pl.NS_C, ["cat", "/proc/sys/net/ipv4/tcp_congestion_control"]), check=False).stdout.strip()
    for rate in rates:
        c0 = pl.snapshot_counters(); q0c = pl.qdisc_snapshot(pl.NS_C, pl.VC); q0s = pl.qdisc_snapshot(pl.NS_S, pl.VS)
        cpu0 = (pl.read_stat_cpu(client.pid), pl.read_stat_cpu(server.pid))
        holder = {}
        def work():
            holder["probe"] = pl.run_probe(["udp-echo", "--count", "1000", "--size", "1200", "--rate-mbps", str(rate), "--timeout", "5"], timeout=120)
        th = threading.Thread(target=work); th.start()
        expected = 1000 * 1200 * 8 / (rate * 1e6)
        time.sleep(max(0.08, expected * 0.25))
        ss_out = []
        for k in range(3):
            p = pl.run(pl.ns_cmd(pl.NS_C, ["ss", "-tin"]), check=False)
            ss_out.append((p.stdout or "").strip())
            time.sleep(0.12)
        th.join()
        res = holder.get("probe", {})
        time.sleep(0.5)
        c1 = pl.snapshot_counters(); q1c = pl.qdisc_snapshot(pl.NS_C, pl.VC); q1s = pl.qdisc_snapshot(pl.NS_S, pl.VS)
        cpu1 = (pl.read_stat_cpu(client.pid), pl.read_stat_cpu(server.pid))
        cd = pl.merge_delta(c0, c1)
        qd_c = {k: q1c["parsed"][k] - q0c["parsed"][k] for k in q0c["parsed"]}
        qd_s = {k: q1s["parsed"][k] - q0s["parsed"][k] for k in q0s["parsed"]}
        rec = {"case": case, "env": rec_env, "rate": rate, "probe": res, "ss": ss_out,
               "tcp_congestion_control": cc, "qdisc_client_delta": qd_c, "qdisc_server_delta": qd_s,
               "counters_delta": cd,
               "cpu_s": [round(cpu1[0]-cpu0[0],2) if cpu0[0] is not None and cpu1[0] is not None else None,
                          round(cpu1[1]-cpu0[1],2) if cpu0[1] is not None and cpu1[1] is not None else None]}
        records.append(rec)
        with open(out_dir + "/records.json", "w") as f: json.dump(records, f, indent=2)
        u = res; l = u.get("latency_ms") or {}
        ss_short = ""
        for line in ss_out[len(ss_out)//2].splitlines():
            if "8443" in line or "ESTAB" in line:
                ss_short += line.strip()[:220] + " || "
        print("AB case=%s rate=%s recv=%s loss=%s goodput=%s p50=%s p95=%s qdC=%s cpu=%s" % (
              case, rate, u.get("datagrams_received"), u.get("loss_pct"), u.get("goodput_mbps"), l.get("p50"), l.get("p95"), qd_c, rec["cpu_s"]), flush=True)
        print("   SS: " + ss_short[:700], flush=True)
    print("STDERR_CLIENT: " + " | ".join(ccerr.strip().splitlines()[-6:])[:900], flush=True)
    print("STDERR_SERVER: " + " | ".join(serr_txt.strip().splitlines()[-6:])[:900], flush=True)
except Exception:
    import traceback; traceback.print_exc()
finally:
    if client is not None and client.poll() is None:
        try: client.send_signal(signal.SIGINT); client.wait(timeout=20)
        except Exception:
            try: client.kill()
            except Exception: pass
    if server is not None and server.poll() is None:
        try: server.send_signal(signal.SIGINT); server.wait(timeout=15)
        except Exception:
            try: server.kill()
            except Exception: pass
    if target is not None and target.poll() is None:
        try: target.terminate()
        except Exception: pass
    try: pl.topology_down(quiet=True)
    except Exception: pass
print("AB_DONE " + case, flush=True)
