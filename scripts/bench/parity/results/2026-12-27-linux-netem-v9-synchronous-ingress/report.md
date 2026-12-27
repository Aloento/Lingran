# Tsubasa parity benchmark report

Generated: 2026-12-27T06:43:16Z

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
| carrier-faketcp-adaptive | adaptive | our-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.48 [40.48, 40.48] | 40.52 [40.51, 40.53] | 40.85 [40.78, 40.97] |
| carrier-faketcp-adaptive | adaptive | upstream-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.37 [40.37, 40.38] | 40.40 [40.39, 40.40] | 40.46 [40.45, 40.48] |
| carrier-udp-block-auto | adaptive | our-tun | 3 | 0.89 [0.89, 0.89] | 23.07 [23.07, 23.08] | 40.38 [40.38, 40.39] | 40.41 [40.41, 40.42] | 40.51 [40.45, 40.65] |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.77 [3.69, 3.77] | 98.14 [96.05, 98.16] | 40.37 [40.37, 40.37] | 40.40 [40.39, 40.41] | 40.47 [40.45, 40.47] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.06 [148.04, 148.21] | 155.08 [154.74, 155.10] | 157.21 [157.00, 157.25] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.26 [148.20, 148.50] | 154.91 [154.90, 155.09] | 157.24 [157.06, 157.28] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.08 [221.98, 222.26] | 232.10 [232.04, 232.89] | 235.19 [234.92, 236.00] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.48 [222.37, 222.63] | 232.60 [232.29, 232.70] | 235.72 [235.64, 235.98] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.36 [120.36, 120.37] | 120.39 [120.39, 120.41] | 120.42 [120.42, 120.69] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.36 [120.35, 120.36] | 120.38 [120.37, 120.39] | 120.45 [120.43, 120.67] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.37 [120.37, 120.37] | 127.90 [127.54, 128.49] | 134.59 [132.71, 135.13] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.36 [120.36, 120.36] | 127.49 [126.47, 127.51] | 132.58 [131.84, 133.51] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 121.55 [121.50, 122.49] | 133.65 [133.61, 135.42] | 149.07 [140.98, 155.20] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.52 [120.49, 120.54] | 133.59 [133.50, 134.60] | 156.37 [154.51, 159.44] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 125.37 [125.36, 125.51] | 134.85 [134.58, 134.85] | 145.45 [137.10, 148.40] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.46 [124.29, 124.51] | 134.32 [134.31, 135.16] | 146.18 [136.52, 161.06] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 128.59 [128.07, 133.09] | 137.31 [135.99, 143.51] | 145.40 [141.07, 156.42] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.59 [9.57, 9.60] | 99.92 [99.66, 100.00] | 127.62 [127.55, 127.96] | 146.92 [135.69, 159.47] | 197.10 [159.13, 252.44] |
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
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.40 [4.39, 4.40] | 91.62 [91.45, 91.63] | 40.37 [40.37, 40.38] | 40.40 [40.40, 40.41] | 53.14 [50.28, 54.66] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.63 [91.63, 91.65] | 40.36 [40.36, 40.37] | 40.39 [40.39, 40.41] | 44.36 [40.74, 45.74] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.76 [3.76, 3.77] | 78.37 [78.36, 78.49] | 40.38 [40.37, 40.38] | 40.41 [40.40, 40.42] | 48.97 [48.24, 51.09] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.77 [3.77, 3.77] | 78.64 [78.51, 78.64] | 40.37 [40.36, 40.37] | 40.40 [40.39, 40.40] | 51.74 [40.85, 55.64] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.56 [44.48, 44.62] | 47.90 [47.88, 48.04] | 49.07 [49.00, 49.18] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.76 [44.73, 44.77] | 48.07 [48.04, 48.08] | 49.09 [49.08, 49.10] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.36 [100.36, 100.37] | 100.39 [100.39, 100.39] | 100.43 [100.42, 100.43] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.35 [100.35, 100.35] | 100.38 [100.38, 100.39] | 100.45 [100.44, 100.46] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.36 [20.36, 20.37] | 20.40 [20.40, 20.40] | 20.43 [20.43, 20.44] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.35 [20.35, 20.36] | 20.38 [20.38, 20.39] | 20.46 [20.44, 20.48] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.37 [200.36, 200.38] | 200.40 [200.40, 200.41] | 200.44 [200.42, 200.57] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.35 [200.35, 200.36] | 200.38 [200.38, 200.39] | 200.44 [200.44, 200.45] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 417.07 [409.52, 418.19] | 100.00 [100.00, 100.00] | 5.34 [5.33, 5.43] | 8.38 [8.36, 8.67] | 10.12 [10.02, 10.48] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 480.93 [473.92, 483.28] | 100.00 [100.00, 100.00] | 4.51 [4.48, 4.54] | 6.73 [6.68, 6.88] | 7.81 [7.74, 8.16] |
| throughput-clean-base | base | our-tun | 3 | 452.54 [448.24, 454.52] | 100.00 [100.00, 100.00] | 4.84 [4.82, 4.90] | 7.37 [7.25, 7.38] | 8.63 [8.44, 8.75] |
| throughput-clean-base | base | upstream-tun | 3 | 546.09 [528.17, 558.51] | 100.00 [100.00, 100.00] | 3.74 [3.62, 3.86] | 5.78 [5.57, 6.18] | 6.79 [6.52, 7.44] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 1.870 [1.850, 1.890] | 23.4 [23.1, 23.6] | 510634.7 [505173.3, 516096.0] | — | — |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.550 [0.540, 0.560] | 6.9 [6.7, 7.0] | 150186.7 [147456.0, 152917.3] | — | — |
| carrier-udp-block-auto | our-tun | 3 | 1.260 [1.250, 1.280] | 4.8 [4.8, 4.9] | 458943.2 [455300.8, 466033.8] | — | — |
| carrier-udp-block-auto | upstream-tun | 3 | 1.730 [1.710, 1.750] | 6.7 [6.6, 6.7] | 149586.6 [148104.0, 149786.8] | 620.3 [611.8, 1088.8] | — |
| jitter-20-adaptive | our-tun | 3 | 0.760 [0.740, 0.760] | 12.7 [12.3, 12.7] | 110683.0 [107770.3, 110683.0] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 0.900 [0.900, 0.910] | 15.0 [15.0, 15.2] | 131072.0 [131072.0, 132528.4] | — | — |
| jitter-40-adaptive | our-tun | 3 | 0.740 [0.740, 0.750] | 12.3 [12.3, 12.5] | 107770.3 [107770.3, 109226.7] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 0.890 [0.890, 0.900] | 14.8 [14.8, 15.0] | 129615.6 [129615.6, 131072.0] | — | — |
| loss-00-adaptive | our-tun | 3 | 1.090 [1.080, 1.110] | 13.6 [13.5, 13.9] | 119057.1 [117964.8, 121241.6] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 1.200 [1.180, 1.220] | 15.0 [14.7, 15.2] | 131072.0 [128887.5, 133256.5] | — | — |
| loss-01-adaptive | our-tun | 3 | 1.100 [1.090, 1.120] | 13.7 [13.6, 14.0] | 120149.3 [119057.1, 122333.9] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.310 [1.290, 1.320] | 16.4 [16.1, 16.5] | 143086.9 [140902.4, 144179.2] | — | — |
| loss-05-adaptive | our-tun | 3 | 1.110 [1.080, 1.130] | 13.9 [13.5, 14.1] | 121241.6 [117964.8, 123426.1] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.390 [1.370, 1.390] | 17.4 [17.1, 17.4] | 151825.1 [149640.5, 151825.1] | — | — |
| loss-10-adaptive | our-tun | 3 | 1.140 [1.100, 1.190] | 14.2 [13.7, 14.9] | 124518.4 [120149.3, 129979.7] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.490 [1.450, 1.510] | 18.6 [18.1, 18.9] | 162747.7 [158378.7, 164932.3] | — | — |
| loss-20-adaptive | our-tun | 3 | 1.080 [1.040, 1.120] | 13.5 [13.0, 14.0] | 117964.8 [113595.7, 122333.9] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.660 [1.650, 1.710] | 20.7 [20.6, 21.4] | 181452.4 [180224.0, 187410.1] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.040 [1.010, 1.050] | 8.7 [8.4, 8.7] | 165290.3 [160551.5, 167214.1] | 138.9 [133.0, 140.4] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.100 [1.100, 1.170] | 9.2 [9.2, 9.7] | 174826.2 [174794.4, 185951.5] | 122.1 [121.6, 122.1] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.140 [1.130, 1.170] | 8.1 [8.1, 8.4] | 181315.5 [179987.1, 186392.3] | 131.4 [128.1, 134.9] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 1.200 [1.150, 1.220] | 8.6 [8.2, 8.7] | 190788.9 [182540.5, 193651.6] | 121.9 [121.8, 122.2] | — |
| reorder-25-adaptive | our-tun | 3 | 0.810 [0.790, 0.840] | 13.5 [13.2, 14.0] | 117964.8 [115052.1, 122333.9] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 0.980 [0.970, 0.980] | 16.3 [16.2, 16.3] | 142722.8 [141266.5, 142722.8] | — | — |
| rtt-100-adaptive | our-tun | 3 | 0.820 [0.820, 0.830] | 13.7 [13.7, 13.8] | 119421.2 [119421.2, 120877.5] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 0.920 [0.890, 0.930] | 15.3 [14.8, 15.5] | 133984.7 [129615.6, 135441.1] | — | — |
| rtt-20-adaptive | our-tun | 3 | 0.850 [0.840, 0.860] | 14.2 [14.0, 14.3] | 123790.2 [122333.9, 125246.6] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 0.900 [0.890, 0.920] | 15.0 [14.8, 15.3] | 131072.0 [129615.6, 133984.7] | — | — |
| rtt-200-adaptive | our-tun | 3 | 0.840 [0.840, 0.890] | 14.0 [14.0, 14.8] | 122333.9 [122333.9, 129615.6] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 0.900 [0.900, 0.900] | 15.0 [15.0, 15.0] | 131072.0 [131072.0, 131072.0] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 18.770 [18.700, 18.790] | 234.6 [233.7, 234.9] | 47190.1 [47112.8, 47879.2] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.450 [18.170, 18.780] | 230.6 [227.1, 234.7] | 40746.3 [39616.1, 40821.5] | — | — |
| throughput-clean-base | our-tun | 3 | 18.580 [18.520, 18.660] | 232.2 [231.5, 233.2] | 43051.3 [43033.9, 43324.1] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.530 [18.230, 18.590] | 231.6 [227.9, 232.4] | 35693.7 [34788.1, 36192.2] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 2.590 [1.650, 3.800] | 32.4 [20.6, 47.5] | 707242.7 [450560.0, 1037653.3] |
| carrier-faketcp-adaptive | upstream-tun | 3 | 1.770 [0.390, 1.940] | 22.1 [4.9, 24.2] | 483328.0 [106496.0, 529749.3] |
| carrier-udp-block-auto | our-tun | 3 | 1.430 [1.140, 2.250] | 5.5 [4.4, 8.7] | 520647.1 [415234.3, 819541.5] |
| carrier-udp-block-auto | upstream-tun | 3 | 2.000 [0.980, 2.280] | 7.7 [3.8, 8.8] | 171218.4 [85728.0, 195150.8] |
| jitter-20-adaptive | our-tun | 3 | 0.920 [0.880, 1.120] | 15.3 [14.7, 18.7] | 133984.7 [128159.3, 163111.8] |
| jitter-20-adaptive | upstream-tun | 3 | 0.960 [0.850, 1.020] | 16.0 [14.2, 17.0] | 139810.1 [123790.2, 148548.3] |
| jitter-40-adaptive | our-tun | 3 | 0.920 [0.860, 1.110] | 15.3 [14.3, 18.5] | 133984.7 [125246.6, 161655.5] |
| jitter-40-adaptive | upstream-tun | 3 | 1.040 [0.840, 1.100] | 17.3 [14.0, 18.3] | 151461.0 [122333.9, 160199.1] |
| loss-00-adaptive | our-tun | 3 | 0.580 [0.400, 0.680] | 7.2 [5.0, 8.5] | 63351.5 [43690.7, 74274.1] |
| loss-00-adaptive | upstream-tun | 3 | 1.060 [0.270, 1.110] | 13.2 [3.4, 13.9] | 115780.3 [29491.2, 121241.6] |
| loss-01-adaptive | our-tun | 3 | 0.590 [0.450, 1.020] | 7.4 [5.6, 12.7] | 64443.7 [49152.0, 111411.2] |
| loss-01-adaptive | upstream-tun | 3 | 0.530 [0.320, 1.740] | 6.6 [4.0, 21.7] | 57890.1 [34952.5, 190054.4] |
| loss-05-adaptive | our-tun | 3 | 1.030 [0.600, 1.110] | 12.9 [7.5, 13.9] | 112503.5 [65536.0, 121241.6] |
| loss-05-adaptive | upstream-tun | 3 | 0.780 [0.410, 1.320] | 9.7 [5.1, 16.5] | 85196.8 [44782.9, 144179.2] |
| loss-10-adaptive | our-tun | 3 | 0.920 [0.720, 2.520] | 11.5 [9.0, 31.5] | 100488.5 [78643.2, 275251.2] |
| loss-10-adaptive | upstream-tun | 3 | 1.360 [0.720, 4.380] | 17.0 [9.0, 54.7] | 148548.3 [78643.2, 478412.8] |
| loss-20-adaptive | our-tun | 3 | 1.340 [1.170, 1.420] | 16.7 [14.6, 17.7] | 146363.7 [127795.2, 155101.9] |
| loss-20-adaptive | upstream-tun | 3 | 2.810 [1.890, 4.290] | 35.1 [23.6, 53.6] | 306926.9 [207137.5, 468934.1] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.680 [0.620, 0.810] | 5.7 [5.2, 6.7] | 108094.1 [98538.4, 128993.8] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.810 [0.410, 5.180] | 6.7 [3.4, 43.2] | 128735.7 [65150.7, 823272.7] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 0.960 [0.820, 5.160] | 6.9 [5.9, 36.9] | 152937.2 [130610.1, 820691.1] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 1.580 [0.220, 3.920] | 11.3 [1.6, 28.0] | 250794.7 [34920.8, 623243.9] |
| reorder-25-adaptive | our-tun | 3 | 1.070 [1.010, 1.190] | 17.8 [16.8, 19.8] | 155830.0 [147091.9, 173306.3] |
| reorder-25-adaptive | upstream-tun | 3 | 1.170 [0.970, 7.280] | 19.5 [16.2, 121.3] | 170393.6 [141266.5, 1060226.8] |
| rtt-100-adaptive | our-tun | 3 | 0.510 [0.340, 1.260] | 8.5 [5.7, 21.0] | 74274.1 [49516.1, 183500.8] |
| rtt-100-adaptive | upstream-tun | 3 | 0.590 [0.250, 2.320] | 9.8 [4.2, 38.7] | 85925.0 [36408.9, 337874.5] |
| rtt-20-adaptive | our-tun | 3 | 1.470 [0.660, 3.640] | 24.5 [11.0, 60.7] | 214084.3 [96119.5, 530113.4] |
| rtt-20-adaptive | upstream-tun | 3 | 0.950 [0.230, 1.430] | 15.8 [3.8, 23.8] | 138353.8 [33496.2, 208258.8] |
| rtt-200-adaptive | our-tun | 3 | 2.940 [0.660, 4.720] | 49.0 [11.0, 78.7] | 428168.5 [96119.5, 687399.8] |
| rtt-200-adaptive | upstream-tun | 3 | 0.210 [0.200, 2.000] | 3.5 [3.3, 33.3] | 30583.5 [29127.1, 291271.1] |
| throughput-clean-adaptive | our-tun | 3 | 25.440 [25.360, 25.460] | 318.0 [317.0, 318.2] | 63836.7 [63758.1, 65136.2] |
| throughput-clean-adaptive | upstream-tun | 3 | 25.380 [25.030, 25.560] | 317.2 [312.9, 319.5] | 55456.7 [54573.0, 56154.5] |
| throughput-clean-base | our-tun | 3 | 25.650 [25.460, 25.840] | 320.6 [318.2, 322.9] | 59558.9 [59433.0, 59592.4] |
| throughput-clean-base | upstream-tun | 3 | 26.340 [26.240, 26.450] | 329.2 [328.0, 330.6] | 50574.1 [49262.9, 52511.5] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| carrier-faketcp-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 150186.67 [147456.00, 152917.33] | 510634.67 [505173.33, 516096.00] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.84 [3.84, 3.84] | 3.84 [3.84, 3.84] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_max_ms | 40.84 [40.84, 41.02] | 53.37 [52.95, 54.07] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.37 [40.37, 40.38] | 40.48 [40.48, 40.48] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.40 [40.39, 40.40] | 40.52 [40.51, 40.53] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 40.46 [40.45, 40.48] | 40.85 [40.78, 40.97] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 6.87 [6.75, 7.00] | 23.37 [23.12, 23.62] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 149586.63 [148103.95, 149786.79] | 458943.23 [455300.82, 466033.78] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.69, 3.77] | 0.89 [0.89, 0.89] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivery_ratio | 0.98 [0.96, 0.98] | 0.23 [0.23, 0.23] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | echoes_after_fault | 7808.00 [7592.00, 7808.00] | 0.00 [0.00, 0.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_max_ms | 149.12 [81.48, 161.60] | 52.76 [52.59, 52.96] | below_baseline_range / improvement_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p50_ms | 40.37 [40.37, 40.37] | 40.38 [40.38, 40.39] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p95_ms | 40.40 [40.39, 40.41] | 40.41 [40.41, 40.42] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p99_ms | 40.47 [40.45, 40.47] | 40.51 [40.45, 40.65] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_bytes | 20263970.00 [19962255.00, 20266918.00] | 1650.00 [1650.00, 1650.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_packets | 15803.00 [15598.00, 15808.00] | 22.00 [22.00, 22.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tunnel_cpu_pct | 6.65 [6.58, 6.73] | 4.85 [4.81, 4.92] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 131072.00 [131072.00, 132528.36] | 110683.02 [107770.31, 110683.02] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 160.25 [159.78, 160.25] | 159.97 [159.67, 160.12] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.26 [148.20, 148.50] | 148.06 [148.04, 148.21] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 154.91 [154.90, 155.09] | 155.08 [154.74, 155.10] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.24 [157.06, 157.28] | 157.21 [157.00, 157.25] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.00 [15.00, 15.17] | 12.67 [12.33, 12.67] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 129615.64 [129615.64, 131072.00] | 107770.31 [107770.31, 109226.67] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 239.17 [238.89, 239.60] | 238.76 [238.73, 239.28] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 222.48 [222.37, 222.63] | 222.08 [221.98, 222.26] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.60 [232.29, 232.70] | 232.10 [232.04, 232.89] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.72 [235.64, 235.98] | 235.19 [234.92, 236.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 14.83 [14.83, 15.00] | 12.33 [12.33, 12.50] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 131072.00 [128887.47, 133256.53] | 119057.07 [117964.80, 121241.60] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 121.40 [120.88, 122.31] | 125.44 [125.20, 125.74] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.36 [120.35, 120.36] | 120.36 [120.36, 120.37] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.38 [120.37, 120.39] | 120.39 [120.39, 120.41] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.45 [120.43, 120.67] | 120.42 [120.42, 120.69] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.00 [14.75, 15.25] | 13.62 [13.50, 13.87] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 143086.93 [140902.40, 144179.20] | 120149.33 [119057.07, 122333.87] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 135.97 [135.61, 254.68] | 281.25 [136.71, 281.67] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.36 [120.36, 120.36] | 120.37 [120.37, 120.37] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 127.49 [126.47, 127.51] | 127.90 [127.54, 128.49] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 132.58 [131.84, 133.51] | 134.59 [132.71, 135.13] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.37 [16.12, 16.50] | 13.75 [13.62, 14.00] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 151825.07 [149640.53, 151825.07] | 121241.60 [117964.80, 123426.13] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 259.56 [258.60, 275.48] | 290.22 [150.89, 503.35] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.52 [120.49, 120.54] | 121.55 [121.50, 122.49] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 133.59 [133.50, 134.60] | 133.65 [133.61, 135.42] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 156.37 [154.51, 159.44] | 149.07 [140.98, 155.20] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.37 [17.12, 17.37] | 13.87 [13.50, 14.12] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 162747.73 [158378.67, 164932.27] | 124518.40 [120149.33, 129979.73] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 261.54 [261.47, 264.42] | 302.06 [278.44, 538.09] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.46 [124.29, 124.51] | 125.37 [125.36, 125.51] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 134.32 [134.31, 135.16] | 134.85 [134.58, 134.85] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 146.18 [136.52, 161.06] | 145.45 [137.10, 148.40] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 18.62 [18.12, 18.87] | 14.25 [13.75, 14.87] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 181452.36 [180224.00, 187410.11] | 117964.80 [113595.73, 122333.87] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.59 [9.57, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 522.83 [521.26, 527.54] | 281.36 [180.67, 294.28] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 127.62 [127.55, 127.96] | 128.59 [128.07, 133.09] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 146.92 [135.69, 159.47] | 137.31 [135.99, 143.51] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 197.10 [159.13, 252.44] | 145.40 [141.07, 156.42] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 20.75 [20.62, 21.37] | 13.50 [13.00, 14.00] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 174826.24 [174794.45, 185951.55] | 165290.26 [160551.48, 167214.14] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.40 [4.39, 4.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.92 [0.91, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3738.00 [3738.00, 3741.00] | 3740.00 [3739.00, 3741.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.06 [121.60, 122.10] | 138.95 [133.00, 140.40] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 152.30 [145.96, 153.68] | 161.03 [142.39, 162.62] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.36 [40.36, 40.37] | 40.37 [40.37, 40.38] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.39 [40.39, 40.41] | 40.40 [40.40, 40.41] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 44.36 [40.74, 45.74] | 53.14 [50.28, 54.66] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 9.17 [9.17, 9.75] | 8.67 [8.42, 8.75] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 190788.94 [182540.48, 193651.64] | 181315.47 [179987.07, 186392.27] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.77] | 3.76 [3.76, 3.77] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.78] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3739.00 [3739.00, 3741.00] | 3738.00 [3737.00, 3738.00] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 121.92 [121.79, 122.19] | 131.45 [128.09, 134.86] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 161.60 [145.75, 165.53] | 149.64 [147.03, 153.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.37 [40.36, 40.37] | 40.38 [40.37, 40.38] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.40 [40.39, 40.40] | 40.41 [40.40, 40.42] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 51.74 [40.85, 55.64] | 48.97 [48.24, 51.09] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 8.57 [8.21, 8.71] | 8.14 [8.07, 8.36] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 142722.84 [141266.49, 142722.84] | 117964.80 [115052.09, 122333.87] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.36 [50.23, 50.52] | 51.25 [51.07, 53.08] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.76 [44.73, 44.77] | 44.56 [44.48, 44.62] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 48.07 [48.04, 48.08] | 47.90 [47.88, 48.04] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.09 [49.08, 49.10] | 49.07 [49.00, 49.18] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.33 [16.17, 16.33] | 13.50 [13.17, 14.00] | below_baseline_range / improvement_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 133984.71 [129615.64, 135441.07] | 119421.16 [119421.16, 120877.51] | below_baseline_range / improvement_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 100.95 [100.88, 101.01] | 105.52 [105.34, 105.98] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.35 [100.35, 100.35] | 100.36 [100.36, 100.37] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.38 [100.38, 100.39] | 100.39 [100.39, 100.39] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.45 [100.44, 100.46] | 100.43 [100.42, 100.43] | below_baseline_range / improvement_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.33 [14.83, 15.50] | 13.67 [13.67, 13.83] | below_baseline_range / improvement_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 131072.00 [129615.64, 133984.71] | 123790.22 [122333.87, 125246.58] | below_baseline_range / improvement_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 21.14 [21.06, 21.38] | 25.60 [25.27, 25.62] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.35 [20.35, 20.36] | 20.36 [20.36, 20.37] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.38 [20.38, 20.39] | 20.40 [20.40, 20.40] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.46 [20.44, 20.48] | 20.43 [20.43, 20.44] | below_baseline_range / improvement_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.00 [14.83, 15.33] | 14.17 [14.00, 14.33] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 131072.00 [131072.00, 131072.00] | 122333.87 [122333.87, 129615.64] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.03 [200.82, 201.22] | 205.49 [204.79, 205.72] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.35 [200.35, 200.36] | 200.37 [200.36, 200.38] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.38 [200.38, 200.39] | 200.40 [200.40, 200.41] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.44 [200.44, 200.45] | 200.44 [200.42, 200.57] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.00 [15.00, 15.00] | 14.00 [14.00, 14.83] | below_baseline_range / improvement_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 40746.32 [39616.12, 40821.54] | 47190.07 [47112.80, 47879.20] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 480.93 [473.92, 483.28] | 417.07 [409.52, 418.19] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 11.66 [10.24, 12.78] | 15.51 [13.85, 16.86] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 4.51 [4.48, 4.54] | 5.34 [5.33, 5.43] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 6.73 [6.68, 6.88] | 8.38 [8.36, 8.67] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 7.81 [7.74, 8.16] | 10.12 [10.02, 10.48] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 230.62 [227.12, 234.75] | 234.62 [233.74, 234.87] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 35693.75 [34788.15, 36192.24] | 43051.27 [43033.86, 43324.10] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 546.09 [528.17, 558.51] | 452.54 [448.24, 454.52] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 9.33 [8.89, 10.52] | 11.56 [11.35, 12.55] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 3.74 [3.62, 3.86] | 4.84 [4.82, 4.90] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 5.78 [5.57, 6.18] | 7.37 [7.25, 7.38] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 6.79 [6.52, 7.44] | 8.63 [8.44, 8.75] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 231.62 [227.87, 232.36] | 232.25 [231.50, 233.17] | overlapping_ranges / within_variance |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
