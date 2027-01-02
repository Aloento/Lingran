import json, os, signal, subprocess, sys, time
sys.path.insert(0, "/home/ubuntu/perf-tun-20270102")
import perf_lab as pl
D = pl.D
out_dir = D + "/results/udp-diag"
os.makedirs(out_dir, exist_ok=True)
env = pl.dotnet_env({"LINGRAN_FASTTCP_ADMISSION_KEY": pl.read_text(D + "/admission.key").strip(),
                     "LINGRAN_TOKEN": pl.read_text(D + "/token.txt").strip()})
loss = float(sys.argv[1]) if len(sys.argv) > 1 else 5.0
rtt = float(sys.argv[2]) if len(sys.argv) > 2 else 120.0
rates = [float(x) for x in (sys.argv[3].split(",") if len(sys.argv) > 3 else ["5","10","20","40"])]
pl.topology_up()
records = []
target = server = client = None
try:
    pl.apply_cell(loss, rtt)
    tlog = open(out_dir + "/target.log", "w")
    target = subprocess.Popen(pl.ns_cmd(pl.NS_S, [sys.executable, pl.SCRIPT, "_target"]), stdout=tlog, stderr=subprocess.STDOUT)
    pl.wait_for_line(out_dir + "/target.log", "TARGET_READY", target, timeout=20)
    slog = open(out_dir + "/server.log", "w"); serr = open(out_dir + "/server.err.log", "w")
    server = subprocess.Popen(pl.ns_cmd(pl.NS_S, [pl.DOTNET, D + "/server/Lingran.ServerHost.dll", "serve",
                                           "--config", D + "/server.json", "--allow-external-certificate-files"]),
                              stdout=slog, stderr=serr, env=env, cwd=D)
    pl.wait_for_line(out_dir + "/server.log", "serve: listening", server, timeout=60)
    time.sleep(0.5)
    for carrier, cfg, expected in (("streamcore", "client-streamcore.json", "StreamCore"),
                                   ("raw", "client-raw.json", "FastTCP raw"),
                                   ("tlstcp", "client-tlstcp.json", "TLS-TCP")):
        cdir = out_dir + "/" + carrier; os.makedirs(cdir, exist_ok=True)
        clog = open(cdir + "/client.log", "w"); cerr = open(cdir + "/client.err.log", "w")
        state_dir = D + "/run/tunstate-diag-" + carrier
        os.makedirs(state_dir, exist_ok=True)
        client = subprocess.Popen(pl.ns_cmd(pl.NS_C, [pl.DOTNET, D + "/cli/lingran.dll", "run", "--config", D + "/config/" + cfg,
                                                      "--trust-root", D + "/pki/ca.pem", "--tun-state-dir", state_dir]),
                                  stdout=clog, stderr=cerr, env=env, cwd=D)
        pl.wait_for_line(cdir + "/client.log", "tun: ready", client, timeout=60)
        time.sleep(0.8)
        ctext = pl.read_text(cdir + "/client.log")
        assert ("carrier: " + expected) in ctext, ctext
        for rate in rates:
            c0 = pl.snapshot_counters(); q0c = pl.qdisc_snapshot(pl.NS_C, pl.VC); q0s = pl.qdisc_snapshot(pl.NS_S, pl.VS)
            cpu0 = (pl.read_stat_cpu(client.pid), pl.read_stat_cpu(server.pid))
            res = pl.run_probe(["udp-echo", "--count", "1000", "--size", "1200", "--rate-mbps", str(rate), "--timeout", "5"], timeout=120)
            time.sleep(0.5)
            c1 = pl.snapshot_counters(); q1c = pl.qdisc_snapshot(pl.NS_C, pl.VC); q1s = pl.qdisc_snapshot(pl.NS_S, pl.VS)
            cpu1 = (pl.read_stat_cpu(client.pid), pl.read_stat_cpu(server.pid))
            cd = pl.merge_delta(c0, c1)
            qd_c = {k: q1c["parsed"][k] - q0c["parsed"][k] for k in q0c["parsed"]}
            qd_s = {k: q1s["parsed"][k] - q0s["parsed"][k] for k in q0s["parsed"]}
            rec = {"carrier": carrier, "loss": loss, "rtt": rtt, "rate": rate, "probe": res,
                   "qdisc_client_delta": qd_c, "qdisc_server_delta": qd_s, "counters_delta": cd,
                   "cpu_s": [round(cpu1[0]-cpu0[0],2) if cpu0[0] is not None and cpu1[0] is not None else None,
                              round(cpu1[1]-cpu0[1],2) if cpu0[1] is not None and cpu1[1] is not None else None]}
            records.append(rec)
            with open(out_dir + "/records.json", "w") as f: json.dump(records, f, indent=2)
            u = res; print("DIAG %s rate=%s sent=%s recv=%s loss=%s goodput=%s p50=%s p95=%s qdC=%s qdS=%s c_tun0=%s c_raw=%s s_raw=%s cpu=%s" % (
                  carrier, rate, u.get("datagrams_sent"), u.get("datagrams_received"), u.get("loss_pct"), u.get("goodput_mbps"),
                  (u.get("latency_ms") or {}).get("p50"), (u.get("latency_ms") or {}).get("p95"),
                  qd_c, qd_s, cd.get("c_tun0"), cd.get("c_rawtun"), cd.get("s_rawtun"), rec["cpu_s"]), flush=True)
        try: client.send_signal(signal.SIGINT)
        except Exception: pass
        try: client.wait(timeout=20)
        except Exception:
            client.kill(); client.wait()
        client = None
except Exception as e:
    import traceback; traceback.print_exc()
finally:
    if client is not None and client.poll() is None:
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
print("DIAG_DONE")
