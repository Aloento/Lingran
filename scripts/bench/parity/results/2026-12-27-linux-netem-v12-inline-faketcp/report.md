# Tsubasa parity benchmark report

Generated: 2026-12-27T09:55:49Z

- Suite: `netem`; rounds requested: 3; scenario count: 23
- Host: Linux 7.0.0-1024-azure x86_64 / x86_64; kernel: 7.0.0-1024-azure; CPU count: 4
- CPU model: AMD EPYC 9V74 80-Core Processor
- Hostname: runnervmee2he
- netem available: True; running as root: True
- Adapters: `upstream-tun` (tun, carriers: udp,fake-tcp,auto), `our-tun` (tun, carriers: udp,fake-tcp,auto)

## Scenario matrix

| Scenario | Setting | Transport | Impairment / fault |
|---|---|---|---|
| throughput-clean-base | base | udp | netns, no qdisc |
| throughput-clean-adaptive | adaptive | udp | netns, no qdisc |
| loss-00-adaptive | adaptive | udp | delay 60ms, rate 100 Mbit |
| loss-01-adaptive | adaptive | udp | delay 60ms, loss 1%, rate 100 Mbit |
| loss-05-adaptive | adaptive | udp | delay 60ms, loss 5%, rate 100 Mbit |
| loss-10-adaptive | adaptive | udp | delay 60ms, loss 10%, rate 100 Mbit |
| loss-20-adaptive | adaptive | udp | delay 60ms, loss 20%, rate 100 Mbit |
| reorder-25-adaptive | adaptive | udp | delay 20ms ±5ms, reorder 25%/50%, rate 100 Mbit |
| rtt-20-adaptive | adaptive | udp | delay 10ms, rate 100 Mbit |
| rtt-100-adaptive | adaptive | udp | delay 50ms, rate 100 Mbit |
| rtt-200-adaptive | adaptive | udp | delay 100ms, rate 100 Mbit |
| jitter-20-adaptive | adaptive | udp | delay 60ms ±20ms, rate 100 Mbit |
| jitter-40-adaptive | adaptive | udp | delay 80ms ±40ms, rate 100 Mbit |
| recovery-blackout-1s-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit, blackout 1.0s at t=3.5s |
| recovery-blackout-3s-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit, blackout 3.0s at t=3.5s |
| carrier-udp-block-auto | adaptive | auto | delay 20ms, rate 100 Mbit, UDP block at t=6.0s |
| carrier-faketcp-adaptive | adaptive | fake-tcp | delay 20ms, rate 100 Mbit |
| proxy-tcp-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit |
| proxy-tcp-faketcp-adaptive | adaptive | fake-tcp | delay 20ms, rate 100 Mbit |
| proxy-tcp-auto-adaptive | adaptive | auto | delay 20ms, rate 100 Mbit |
| proxy-udp-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit |
| proxy-udp-faketcp-adaptive | adaptive | fake-tcp | delay 20ms, rate 100 Mbit |
| proxy-udp-auto-adaptive | adaptive | auto | delay 20ms, rate 100 Mbit |

Run results: ok=102, skipped=36

Skipped/failed cases:
- `proxy-tcp-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-faketcp-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-faketcp-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-auto-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-auto-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-faketcp-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-faketcp-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-auto-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-auto-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-faketcp-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-faketcp-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-auto-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-auto-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-faketcp-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-faketcp-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-auto-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-auto-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-faketcp-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-faketcp-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-auto-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-auto-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-faketcp-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-faketcp-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-auto-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-auto-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)

## Delivery, throughput and latency

Cells: median [min, max] across completed rounds. Delivered Mbps counts unique measurement payload bytes echoed. RTT is the application round trip through the tunnel.

| Scenario | Setting | Adapter | n | Delivered Mbps | Delivery % | RTT p50 ms | RTT p95 ms | RTT p99 ms |
|---|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | adaptive | our-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.46 [40.45, 40.47] | 40.51 [40.50, 40.53] | 40.86 [40.83, 41.71] |
| carrier-faketcp-adaptive | adaptive | upstream-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.39 [40.39, 40.40] | 40.43 [40.42, 40.44] | 40.53 [40.52, 40.53] |
| carrier-udp-block-auto | adaptive | our-tun | 3 | 3.61 [3.61, 3.61] | 94.09 [94.08, 94.12] | 40.47 [40.46, 40.47] | 40.51 [40.50, 40.51] | 40.85 [40.77, 40.85] |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.69] | 96.07 [96.06, 96.08] | 40.39 [40.39, 40.40] | 40.42 [40.42, 40.43] | 40.49 [40.48, 40.49] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.03 [147.80, 148.09] | 155.00 [154.65, 155.01] | 157.18 [156.86, 157.29] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.41 [148.10, 148.41] | 155.20 [154.97, 155.22] | 157.26 [157.24, 157.36] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.38 [222.03, 222.41] | 232.34 [231.91, 232.81] | 235.62 [235.09, 235.75] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.90 [222.36, 222.97] | 232.23 [232.09, 232.84] | 235.20 [235.12, 235.50] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.39 [120.39, 120.40] | 120.43 [120.41, 120.43] | 120.46 [120.45, 120.47] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.37 [120.37, 120.38] | 120.39 [120.39, 120.41] | 120.46 [120.46, 120.50] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.39 [120.37, 120.39] | 127.53 [127.26, 128.34] | 132.85 [132.59, 132.86] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.38 [120.37, 120.38] | 127.76 [127.56, 128.53] | 134.66 [132.57, 135.55] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 121.84 [121.65, 121.85] | 133.37 [132.90, 133.54] | 136.57 [135.56, 143.04] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [99.96, 100.00] | 120.82 [120.60, 121.04] | 134.37 [133.62, 135.62] | 159.57 [155.08, 160.82] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 125.56 [124.96, 125.88] | 136.13 [134.54, 136.78] | 144.97 [136.91, 149.30] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.40 [124.13, 124.66] | 134.74 [134.15, 135.63] | 158.09 [147.48, 160.38] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 128.09 [127.95, 129.57] | 136.26 [135.70, 138.18] | 140.16 [137.43, 145.33] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.59 [9.58, 9.60] | 99.90 [99.80, 99.95] | 127.91 [127.71, 128.06] | 158.14 [138.10, 158.46] | 255.33 [191.35, 261.09] |
| proxy-tcp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-tcp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-tcp-auto-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-tcp-auto-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-tcp-faketcp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-tcp-faketcp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-udp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-udp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-udp-auto-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-udp-auto-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-udp-faketcp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-udp-faketcp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.40 [4.39, 4.40] | 91.62 [91.50, 91.62] | 40.40 [40.39, 40.41] | 40.45 [40.45, 40.45] | 53.62 [51.47, 54.73] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.39, 4.40] | 91.65 [91.40, 91.67] | 40.38 [40.38, 40.39] | 40.42 [40.42, 40.42] | 41.11 [40.75, 43.80] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.77 [3.77, 3.77] | 78.51 [78.49, 78.54] | 40.39 [40.39, 40.39] | 40.43 [40.43, 40.45] | 57.59 [54.97, 58.61] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.77 [3.77, 3.77] | 78.53 [78.53, 78.64] | 40.38 [40.37, 40.38] | 40.42 [40.41, 40.43] | 48.82 [41.78, 53.73] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.60 [44.51, 44.62] | 47.99 [47.94, 48.05] | 49.09 [49.09, 49.15] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.66 [44.61, 44.76] | 47.97 [47.97, 47.97] | 49.03 [48.98, 49.06] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.38 [100.38, 100.38] | 100.42 [100.41, 100.42] | 100.45 [100.45, 100.47] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.37 [100.37, 100.37] | 100.41 [100.40, 100.41] | 100.50 [100.47, 100.56] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.39 [20.39, 20.40] | 20.43 [20.42, 20.43] | 20.48 [20.45, 20.49] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.37 [20.37, 20.37] | 20.40 [20.39, 20.40] | 20.49 [20.49, 20.52] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.39 [200.39, 200.39] | 200.42 [200.42, 200.43] | 200.46 [200.45, 200.49] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.37 [200.37, 200.37] | 200.40 [200.40, 200.41] | 200.49 [200.49, 200.53] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 350.98 [349.75, 355.04] | 100.00 [100.00, 100.00] | 6.31 [6.25, 6.32] | 10.53 [10.44, 10.77] | 13.22 [13.15, 13.55] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 417.11 [414.20, 423.10] | 100.00 [100.00, 100.00] | 5.16 [5.12, 5.23] | 7.75 [7.72, 7.82] | 9.07 [9.03, 9.33] |
| throughput-clean-base | base | our-tun | 3 | 398.58 [389.62, 402.09] | 100.00 [100.00, 100.00] | 5.52 [5.48, 5.63] | 8.39 [8.36, 8.48] | 9.86 [9.76, 9.88] |
| throughput-clean-base | base | upstream-tun | 3 | 484.42 [480.48, 491.77] | 100.00 [100.00, 100.00] | 4.21 [4.14, 4.26] | 6.46 [6.42, 6.46] | 7.64 [7.61, 7.71] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 1.460 [1.410, 1.490] | 18.2 [17.6, 18.6] | 398677.3 [385024.0, 406869.3] | — | — |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.650 [0.650, 0.690] | 8.1 [8.1, 8.6] | 177493.3 [177493.3, 188416.0] | — | — |
| carrier-udp-block-auto | our-tun | 3 | 3.930 [3.740, 3.980] | 15.1 [14.4, 15.3] | 350846.6 [334021.0, 355419.2] | 1664.2 [1661.2, 1674.5] | — |
| carrier-udp-block-auto | upstream-tun | 3 | 1.970 [1.950, 2.050] | 7.6 [7.5, 7.9] | 172279.0 [170564.2, 179293.1] | 1083.3 [1080.5, 1087.5] | — |
| jitter-20-adaptive | our-tun | 3 | 0.950 [0.920, 1.000] | 15.8 [15.3, 16.7] | 138353.8 [133984.7, 145635.6] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 1.100 [1.040, 1.110] | 18.3 [17.3, 18.5] | 160199.1 [151461.0, 161655.5] | — | — |
| jitter-40-adaptive | our-tun | 3 | 0.960 [0.910, 0.970] | 16.0 [15.2, 16.2] | 139810.1 [132528.4, 141266.5] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 1.070 [1.030, 1.080] | 17.8 [17.2, 18.0] | 155830.0 [150004.6, 157286.4] | — | — |
| loss-00-adaptive | our-tun | 3 | 1.400 [1.330, 1.430] | 17.5 [16.6, 17.9] | 152917.3 [145271.5, 156194.1] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 1.320 [1.310, 1.440] | 16.5 [16.4, 18.0] | 144179.2 [143086.9, 157286.4] | — | — |
| loss-01-adaptive | our-tun | 3 | 1.330 [1.290, 1.380] | 16.6 [16.1, 17.2] | 145271.5 [140902.4, 150732.8] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.520 [1.440, 1.520] | 19.0 [18.0, 19.0] | 166024.5 [157286.4, 166024.5] | — | — |
| loss-05-adaptive | our-tun | 3 | 1.470 [1.350, 1.560] | 18.4 [16.9, 19.5] | 160563.2 [147456.0, 170393.6] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.560 [1.520, 1.680] | 19.5 [19.0, 21.0] | 170393.6 [166024.5, 183569.6] | — | — |
| loss-10-adaptive | our-tun | 3 | 1.350 [1.330, 1.360] | 16.9 [16.6, 17.0] | 147456.0 [145271.5, 148548.3] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.720 [1.640, 1.740] | 21.5 [20.5, 21.7] | 187869.9 [179131.7, 190054.4] | — | — |
| loss-20-adaptive | our-tun | 3 | 1.440 [1.170, 1.440] | 18.0 [14.6, 18.0] | 157286.4 [127795.2, 157286.4] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.930 [1.830, 1.940] | 24.1 [22.9, 24.2] | 211229.9 [200084.9, 212005.7] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.260 [1.250, 1.260] | 10.5 [10.4, 10.5] | 200291.9 [198702.3, 200547.3] | 127.8 [126.4, 131.4] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.270 [1.270, 1.270] | 10.6 [10.6, 10.6] | 201808.1 [201771.4, 202360.1] | 122.5 [122.3, 122.6] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.330 [1.300, 1.360] | 9.5 [9.3, 9.7] | 211380.8 [206763.3, 216227.5] | 135.2 [133.3, 135.5] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 1.320 [1.310, 1.350] | 9.4 [9.4, 9.6] | 209829.7 [207937.4, 214598.5] | 122.5 [121.7, 122.6] | — |
| reorder-25-adaptive | our-tun | 3 | 1.000 [0.970, 1.140] | 16.7 [16.2, 19.0] | 145635.6 [141266.5, 166024.5] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 1.170 [1.080, 1.200] | 19.5 [18.0, 20.0] | 170393.6 [157286.4, 174762.7] | — | — |
| rtt-100-adaptive | our-tun | 3 | 1.030 [1.020, 1.100] | 17.2 [17.0, 18.3] | 150004.6 [148548.3, 160199.1] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 1.060 [1.030, 1.080] | 17.7 [17.2, 18.0] | 154373.7 [150004.6, 157286.4] | — | — |
| rtt-20-adaptive | our-tun | 3 | 1.040 [1.030, 1.050] | 17.3 [17.2, 17.5] | 151461.0 [150004.6, 152917.3] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 1.040 [1.020, 1.040] | 17.3 [17.0, 17.3] | 151461.0 [148548.3, 151461.0] | — | — |
| rtt-200-adaptive | our-tun | 3 | 1.030 [0.940, 1.030] | 17.2 [15.7, 17.2] | 150004.6 [136897.4, 150004.6] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 1.040 [1.040, 1.060] | 17.3 [17.3, 17.7] | 151461.0 [151461.0, 154373.7] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 18.590 [18.340, 18.690] | 232.4 [229.2, 233.6] | 55199.2 [54983.8, 55538.9] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.620 [18.530, 19.190] | 232.7 [231.6, 239.9] | 46909.3 [46145.8, 48240.7] | — | — |
| throughput-clean-base | our-tun | 3 | 18.670 [18.550, 18.870] | 233.4 [231.9, 235.8] | 48800.2 [48687.3, 50774.0] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.640 [18.630, 18.780] | 233.0 [232.9, 234.7] | 40347.8 [39723.0, 40983.1] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 0.660 [0.640, 3.210] | 8.2 [8.0, 40.1] | 180224.0 [174762.7, 876544.0] |
| carrier-faketcp-adaptive | upstream-tun | 3 | 2.040 [0.400, 2.380] | 25.5 [5.0, 29.7] | 557056.0 [109226.7, 649898.7] |
| carrier-udp-block-auto | our-tun | 3 | 6.590 [5.380, 8.940] | 25.3 [20.7, 34.4] | 588315.3 [480490.2, 798353.7] |
| carrier-udp-block-auto | upstream-tun | 3 | 5.850 [2.860, 6.220] | 22.5 [11.0, 23.9] | 511692.5 [250110.7, 544001.5] |
| jitter-20-adaptive | our-tun | 3 | 1.320 [1.310, 1.330] | 22.0 [21.8, 22.2] | 192238.9 [190782.6, 193695.3] |
| jitter-20-adaptive | upstream-tun | 3 | 1.980 [1.190, 7.490] | 33.0 [19.8, 124.8] | 288358.4 [173306.3, 1090810.3] |
| jitter-40-adaptive | our-tun | 3 | 1.240 [1.130, 1.280] | 20.7 [18.8, 21.3] | 180588.1 [164568.2, 186413.5] |
| jitter-40-adaptive | upstream-tun | 3 | 1.270 [1.060, 1.440] | 21.2 [17.7, 24.0] | 184957.2 [154373.7, 209715.2] |
| loss-00-adaptive | our-tun | 3 | 1.820 [0.900, 7.650] | 22.7 [11.2, 95.6] | 198792.5 [98304.0, 835584.0] |
| loss-00-adaptive | upstream-tun | 3 | 0.340 [0.200, 0.470] | 4.2 [2.5, 5.9] | 37137.1 [21845.3, 51336.5] |
| loss-01-adaptive | our-tun | 3 | 0.800 [0.600, 0.800] | 10.0 [7.5, 10.0] | 87381.3 [65536.0, 87381.3] |
| loss-01-adaptive | upstream-tun | 3 | 2.180 [0.470, 2.320] | 27.2 [5.9, 29.0] | 238114.1 [51336.5, 253405.9] |
| loss-05-adaptive | our-tun | 3 | 1.530 [1.150, 5.180] | 19.1 [14.4, 64.7] | 167116.8 [125610.7, 565794.1] |
| loss-05-adaptive | upstream-tun | 3 | 1.480 [1.190, 4.180] | 18.5 [14.9, 52.2] | 161655.5 [129979.7, 456738.7] |
| loss-10-adaptive | our-tun | 3 | 1.500 [1.350, 1.530] | 18.7 [16.9, 19.1] | 163840.0 [147456.0, 167116.8] |
| loss-10-adaptive | upstream-tun | 3 | 1.680 [1.200, 2.980] | 21.0 [15.0, 37.2] | 183500.8 [131072.0, 325495.5] |
| loss-20-adaptive | our-tun | 3 | 1.540 [1.310, 1.730] | 19.2 [16.4, 21.6] | 168209.1 [143086.9, 188962.1] |
| loss-20-adaptive | upstream-tun | 3 | 2.010 [1.310, 9.960] | 25.1 [16.4, 124.5] | 219655.4 [143230.2, 1090077.8] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 4.570 [2.250, 5.520] | 38.1 [18.7, 46.0] | 726455.7 [357664.2, 878588.3] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.190 [0.840, 5.380] | 9.9 [7.0, 44.8] | 189095.8 [133844.5, 854748.3] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.140 [0.940, 3.720] | 8.1 [6.7, 26.6] | 181315.5 [149397.0, 591445.7] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.570 [0.450, 1.240] | 4.1 [3.2, 8.9] | 90608.3 [71532.8, 196826.3] |
| reorder-25-adaptive | our-tun | 3 | 1.360 [1.270, 4.560] | 22.7 [21.2, 76.0] | 198064.4 [184957.2, 664098.1] |
| reorder-25-adaptive | upstream-tun | 3 | 1.270 [1.060, 1.350] | 21.2 [17.7, 22.5] | 184957.2 [154373.7, 196608.0] |
| rtt-100-adaptive | our-tun | 3 | 0.570 [0.540, 0.680] | 9.5 [9.0, 11.3] | 83012.3 [78643.2, 99032.2] |
| rtt-100-adaptive | upstream-tun | 3 | 0.530 [0.270, 0.590] | 8.8 [4.5, 9.8] | 77186.8 [39321.6, 85925.0] |
| rtt-20-adaptive | our-tun | 3 | 6.280 [5.440, 6.640] | 104.7 [90.7, 110.7] | 914591.3 [792257.4, 967020.1] |
| rtt-20-adaptive | upstream-tun | 3 | 1.420 [0.960, 1.530] | 23.7 [16.0, 25.5] | 206802.5 [139810.1, 222822.4] |
| rtt-200-adaptive | our-tun | 3 | 3.590 [0.630, 6.010] | 59.8 [10.5, 100.2] | 522831.6 [91750.4, 875269.7] |
| rtt-200-adaptive | upstream-tun | 3 | 0.310 [0.200, 0.330] | 5.2 [3.3, 5.5] | 45147.0 [29127.1, 48059.7] |
| throughput-clean-adaptive | our-tun | 3 | 25.280 [25.100, 25.310] | 316.0 [313.7, 316.4] | 75250.4 [74750.8, 75525.8] |
| throughput-clean-adaptive | upstream-tun | 3 | 25.850 [25.540, 26.160] | 323.1 [319.2, 327.0] | 64655.3 [64063.8, 65762.2] |
| throughput-clean-base | our-tun | 3 | 25.890 [25.780, 25.920] | 323.6 [322.2, 324.0] | 67820.5 [67593.7, 69662.9] |
| throughput-clean-base | upstream-tun | 3 | 26.730 [26.570, 26.750] | 334.1 [332.1, 334.4] | 57902.5 [56652.7, 58332.2] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| carrier-faketcp-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 177493.33 [177493.33, 188416.00] | 398677.33 [385024.00, 406869.33] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.84 [3.84, 3.84] | 3.84 [3.84, 3.84] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_max_ms | 41.41 [40.98, 42.88] | 58.19 [57.61, 59.30] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.39 [40.39, 40.40] | 40.46 [40.45, 40.47] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.43 [40.42, 40.44] | 40.51 [40.50, 40.53] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 40.53 [40.52, 40.53] | 40.86 [40.83, 41.71] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 8.12 [8.12, 8.62] | 18.25 [17.62, 18.62] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 172279.05 [170564.16, 179293.10] | 350846.59 [334021.04, 355419.22] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivered_mbps | 3.69 [3.69, 3.69] | 3.61 [3.61, 3.61] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivery_ratio | 0.96 [0.96, 0.96] | 0.94 [0.94, 0.94] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | echoes_after_fault | 7590.00 [7589.00, 7591.00] | 7386.00 [7384.00, 7387.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | recovery_ms | 1083.26 [1080.54, 1087.53] | 1664.17 [1661.20, 1674.48] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_max_ms | 80.51 [80.48, 81.53] | 153.28 [149.37, 163.07] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p50_ms | 40.39 [40.39, 40.40] | 40.47 [40.46, 40.47] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p95_ms | 40.42 [40.42, 40.43] | 40.51 [40.50, 40.51] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p99_ms | 40.49 [40.48, 40.49] | 40.85 [40.77, 40.85] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_bytes | 19958466.00 [19955827.00, 19958508.00] | 19979708.00 [19977656.00, 19985128.00] | above_baseline_range / improvement_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_packets | 15596.00 [15594.00, 15597.00] | 15537.00 [15534.00, 15542.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tunnel_cpu_pct | 7.58 [7.50, 7.88] | 15.12 [14.38, 15.31] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 160199.11 [151460.98, 161655.47] | 138353.78 [133984.71, 145635.56] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 159.61 [159.48, 160.02] | 159.95 [159.79, 159.99] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.41 [148.10, 148.41] | 148.03 [147.80, 148.09] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 155.20 [154.97, 155.22] | 155.00 [154.65, 155.01] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.26 [157.24, 157.36] | 157.18 [156.86, 157.29] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 18.33 [17.33, 18.50] | 15.83 [15.33, 16.67] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 155830.04 [150004.62, 157286.40] | 139810.13 [132528.36, 141266.49] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 238.73 [238.36, 239.83] | 239.09 [238.85, 239.25] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 222.90 [222.36, 222.97] | 222.38 [222.03, 222.41] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.23 [232.09, 232.84] | 232.34 [231.91, 232.81] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.20 [235.12, 235.50] | 235.62 [235.09, 235.75] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.83 [17.17, 18.00] | 16.00 [15.17, 16.17] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 144179.20 [143086.93, 157286.40] | 152917.33 [145271.47, 156194.13] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 120.98 [120.87, 122.32] | 126.87 [126.73, 126.93] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.37 [120.37, 120.38] | 120.39 [120.39, 120.40] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.39 [120.39, 120.41] | 120.43 [120.41, 120.43] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.46 [120.46, 120.50] | 120.46 [120.45, 120.47] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.50 [16.37, 18.00] | 17.50 [16.62, 17.87] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 166024.53 [157286.40, 166024.53] | 145271.47 [140902.40, 150732.80] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 255.59 [135.67, 258.58] | 137.20 [135.71, 149.02] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.38 [120.37, 120.38] | 120.39 [120.37, 120.39] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 127.76 [127.56, 128.53] | 127.53 [127.26, 128.34] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 134.66 [132.57, 135.55] | 132.85 [132.59, 132.86] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 19.00 [18.00, 19.00] | 16.62 [16.12, 17.25] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 170393.60 [166024.53, 183569.64] | 160563.20 [147456.00, 170393.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 283.63 [278.39, 521.73] | 273.85 [143.91, 276.89] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.82 [120.60, 121.04] | 121.84 [121.65, 121.85] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 134.37 [133.62, 135.62] | 133.37 [132.90, 133.54] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 159.57 [155.08, 160.82] | 136.57 [135.56, 143.04] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 19.50 [19.00, 21.00] | 18.37 [16.87, 19.50] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 187869.87 [179131.73, 190054.40] | 147456.00 [145271.47, 148548.27] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 275.55 [271.77, 282.36] | 289.85 [279.25, 534.80] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.40 [124.13, 124.66] | 125.56 [124.96, 125.88] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 134.74 [134.15, 135.63] | 136.13 [134.54, 136.78] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 158.09 [147.48, 160.38] | 144.97 [136.91, 149.30] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 21.50 [20.50, 21.75] | 16.87 [16.62, 17.00] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 211229.93 [200084.88, 212005.74] | 157286.40 [127795.20, 157286.40] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.59 [9.58, 9.60] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | above_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 528.96 [290.50, 530.04] | 367.56 [280.54, 531.53] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 127.91 [127.71, 128.06] | 128.09 [127.95, 129.57] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 158.14 [138.10, 158.46] | 136.26 [135.70, 138.18] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 255.33 [191.35, 261.09] | 140.16 [137.43, 145.33] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 24.12 [22.87, 24.25] | 18.00 [14.62, 18.00] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 201808.13 [201771.44, 202360.13] | 200291.94 [198702.32, 200547.32] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.39, 4.40] | 4.40 [4.39, 4.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.91, 0.92] | 0.92 [0.92, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3739.00 [3739.00, 3740.00] | 3739.00 [3738.00, 3739.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.48 [122.34, 122.58] | 127.84 [126.38, 131.42] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 150.33 [121.48, 151.74] | 151.65 [148.60, 153.74] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.38 [40.38, 40.39] | 40.40 [40.39, 40.41] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.42 [40.42, 40.42] | 40.45 [40.45, 40.45] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 41.11 [40.75, 43.80] | 53.62 [51.47, 54.73] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 10.58 [10.58, 10.58] | 10.50 [10.42, 10.50] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 209829.65 [207937.41, 214598.51] | 211380.82 [206763.26, 216227.46] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.77] | 3.77 [3.77, 3.77] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.79 [0.78, 0.79] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3737.00 [3737.00, 3740.00] | 3740.00 [3736.00, 3741.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.51 [121.75, 122.61] | 135.24 [133.28, 135.50] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 154.82 [149.72, 163.62] | 161.62 [155.00, 162.63] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.38 [40.37, 40.38] | 40.39 [40.39, 40.39] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.42 [40.41, 40.43] | 40.43 [40.43, 40.45] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 48.82 [41.78, 53.73] | 57.59 [54.97, 58.61] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 9.43 [9.36, 9.64] | 9.50 [9.29, 9.71] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 170393.60 [157286.40, 174762.67] | 145635.56 [141266.49, 166024.53] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.18 [50.10, 50.27] | 53.97 [51.60, 54.49] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.66 [44.61, 44.76] | 44.60 [44.51, 44.62] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 47.97 [47.97, 47.97] | 47.99 [47.94, 48.05] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.03 [48.98, 49.06] | 49.09 [49.09, 49.15] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 19.50 [18.00, 20.00] | 16.67 [16.17, 19.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 154373.69 [150004.62, 157286.40] | 150004.62 [148548.27, 160199.11] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 101.28 [101.01, 102.59] | 106.85 [106.69, 106.95] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.37 [100.37, 100.37] | 100.38 [100.38, 100.38] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.41 [100.40, 100.41] | 100.42 [100.41, 100.42] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.50 [100.47, 100.56] | 100.45 [100.45, 100.47] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.67 [17.17, 18.00] | 17.17 [17.00, 18.33] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 151460.98 [148548.27, 151460.98] | 151460.98 [150004.62, 152917.33] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 21.01 [20.89, 22.47] | 26.71 [26.02, 27.92] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.37 [20.37, 20.37] | 20.39 [20.39, 20.40] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.40 [20.39, 20.40] | 20.43 [20.42, 20.43] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.49 [20.49, 20.52] | 20.48 [20.45, 20.49] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.33 [17.00, 17.33] | 17.33 [17.17, 17.50] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 151460.98 [151460.98, 154373.69] | 150004.62 [136897.42, 150004.62] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.86 [201.10, 203.09] | 206.34 [205.65, 206.74] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.37 [200.37, 200.37] | 200.39 [200.39, 200.39] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.40 [200.40, 200.41] | 200.42 [200.42, 200.43] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.49 [200.49, 200.53] | 200.46 [200.45, 200.49] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.33 [17.33, 17.67] | 17.17 [15.67, 17.17] | below_baseline_range / improvement_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 46909.25 [46145.79, 48240.73] | 55199.22 [54983.78, 55538.92] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 417.11 [414.20, 423.10] | 350.98 [349.75, 355.04] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 12.56 [12.42, 15.04] | 21.71 [19.52, 24.43] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 5.16 [5.12, 5.23] | 6.31 [6.25, 6.32] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 7.75 [7.72, 7.82] | 10.53 [10.44, 10.77] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 9.07 [9.03, 9.33] | 13.22 [13.15, 13.55] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 232.75 [231.62, 239.87] | 232.37 [229.25, 233.62] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 40347.80 [39722.96, 40983.12] | 48800.22 [48687.31, 50774.00] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 484.42 [480.48, 491.77] | 398.58 [389.62, 402.09] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 11.75 [10.14, 13.44] | 14.19 [12.84, 14.71] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 4.21 [4.14, 4.26] | 5.52 [5.48, 5.63] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 6.46 [6.42, 6.46] | 8.39 [8.36, 8.48] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 7.64 [7.61, 7.71] | 9.86 [9.76, 9.88] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 233.00 [232.87, 234.74] | 233.37 [231.87, 235.83] | overlapping_ranges / within_variance |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
