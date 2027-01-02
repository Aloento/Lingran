import json, sys, os
base="/home/ubuntu/perf-tun-20270102/results"
for cell in ["smoke","1-pct-20ms","5-pct-120ms"]:
    p=os.path.join(base,"summary-%s.json"%cell)
    if not os.path.exists(p): continue
    d=json.load(open(p))
    print("=====", cell, "rtt", d.get("rtt_ms"), "loss", d.get("loss_pct"), "rate", d.get("rate_mbit"))
    for name,c in d["carriers"].items():
        print("--", name, "ok=", c.get("ok"), "exit=", c.get("client_exit_code"), "clean=", c.get("stopped_cleanly"))
        if c.get("errors"): print("   errors:", c["errors"])
        pr=c.get("probes",{})
        b=pr.get("tcp_bulk",{}); print("   tcp_bulk: mbps=%s elapsed=%s sha=%s exact=%s err=%s"%(b.get("goodput_mbps"),b.get("elapsed_s"),b.get("sha256_match"),b.get("exact_bytes"),b.get("error")))
        t=pr.get("tcp_ping",{}); l=t.get("latency_ms",{}); print("   tcp_ping: iters=%s fail=%s p50=%s p95=%s err=%s"%(t.get("iterations"),t.get("failures"),l.get("p50"),l.get("p95"),t.get("error")))
        u=pr.get("udp_echo",{}); l=u.get("latency_ms",{}); print("   udp_echo: sent=%s recv=%s lost=%s loss=%s bad=%s size=%s offered=%s goodput=%s p50=%s p95=%s err=%s"%(u.get("datagrams_sent"),u.get("datagrams_received"),u.get("lost"),u.get("loss_pct"),u.get("bad_payload"),u.get("payload_size"),u.get("offered_mbps"),u.get("goodput_mbps"),l.get("p50"),l.get("p95"),u.get("error")))
        for k in ("icmp_v4","icmp_v6"):
            i=pr.get(k,{}); l=i.get("latency_ms",{}); print("   %s: sent=%s recv=%s lost=%s loss=%s bad=%s goodput=%s p50=%s p95=%s err=%s"%(k,i.get("requests_sent"),i.get("replies_received"),i.get("lost"),i.get("loss_pct"),i.get("bad_payload"),i.get("goodput_mbps"),l.get("p50"),l.get("p95"),i.get("error")))
        print("   cpu_s:", c.get("cpu_s"))
        cd=c.get("counter_delta",{})
        for k in ("c_tun0","c_veth","c_rawtun","s_veth","s_rawtun"):
            v=cd.get(k,{}); print("     %s rx=%s tx=%s rxdrop=%s txdrop=%s"%(k,v.get("rx_packets"),v.get("tx_packets"),v.get("rx_dropped"),v.get("tx_dropped")))
        q=c.get("qdisc",{})
        print("     qdisc client_delta=%s server_delta=%s client=%s"%(q.get("client_delta"),q.get("server_delta"),(q.get("client",{}).get("parsed"))))
        print("     extra keys:", [k for k in c.keys() if k not in ("carrier","expected_carrier","client_startup","carrier_line","exit_lines","tun_ready_line","dataplane_line","configured_carrier","probes","cpu_s","counter_delta","qdisc","ok","errors","client_exit_code","client_log_tail_final","client_err_tail_final","client_rules_after","stopped_cleanly")])
    print()
