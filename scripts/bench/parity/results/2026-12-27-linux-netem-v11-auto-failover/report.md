# Tsubasa parity benchmark report

Generated: 2026-12-27T08:40:15Z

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
| carrier-faketcp-adaptive | adaptive | our-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.47 [40.46, 40.48] | 40.52 [40.51, 40.56] | 40.76 [40.71, 41.48] |
| carrier-faketcp-adaptive | adaptive | upstream-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.39 [40.38, 40.39] | 40.42 [40.41, 40.42] | 40.51 [40.49, 40.64] |
| carrier-udp-block-auto | adaptive | our-tun | 3 | 3.61 [3.61, 3.61] | 94.06 [94.04, 94.12] | 40.47 [40.46, 40.50] | 40.52 [40.50, 40.56] | 40.74 [40.69, 40.74] |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.69] | 96.10 [96.03, 96.10] | 40.38 [40.37, 40.40] | 40.41 [40.41, 40.44] | 40.54 [40.47, 40.56] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 147.89 [147.72, 148.15] | 154.52 [154.50, 155.25] | 156.72 [156.61, 157.45] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.20 [148.10, 148.75] | 155.05 [154.94, 155.28] | 157.20 [157.17, 157.25] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.25 [222.15, 222.43] | 232.04 [232.03, 232.34] | 235.10 [235.08, 235.31] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 223.03 [222.50, 223.18] | 232.45 [232.42, 232.78] | 235.42 [235.37, 236.03] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.38 [120.37, 120.38] | 120.40 [120.40, 120.41] | 120.48 [120.44, 120.85] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.35 [120.35, 120.37] | 120.38 [120.38, 120.41] | 120.48 [120.47, 120.49] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.37 [120.37, 120.38] | 127.19 [127.16, 128.34] | 132.71 [132.51, 133.55] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.36 [120.36, 120.36] | 128.04 [126.55, 128.27] | 134.52 [131.76, 134.84] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.05 [121.78, 122.46] | 133.97 [133.08, 135.09] | 139.72 [135.91, 140.22] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.64 [120.44, 121.65] | 133.64 [132.78, 158.12] | 157.41 [135.60, 195.50] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 125.50 [125.28, 127.60] | 135.01 [134.61, 139.20] | 145.48 [136.74, 146.80] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.58, 9.60] | 100.00 [99.83, 100.00] | 124.78 [124.43, 127.49] | 157.43 [134.87, 183.13] | 195.73 [157.41, 279.88] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 128.87 [127.99, 129.96] | 137.05 [135.56, 139.06] | 138.96 [137.08, 141.18] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.41 [4.38, 9.60] | 98.04 [45.59, 100.00] | 129.87 [128.08, 159.75] | 196.07 [146.98, 299.44] | 321.33 [168.96, 547.11] |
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
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.40 [4.40, 4.40] | 91.58 [91.57, 91.65] | 40.38 [40.37, 40.40] | 40.43 [40.42, 40.47] | 54.02 [49.80, 56.28] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.67 [91.65, 91.68] | 40.36 [40.36, 40.38] | 40.40 [40.40, 40.42] | 41.78 [41.73, 44.37] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.77 [3.76, 3.77] | 78.44 [78.43, 78.49] | 40.39 [40.38, 40.42] | 40.43 [40.42, 40.48] | 55.26 [49.74, 56.47] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.77 [3.77, 3.77] | 78.53 [78.51, 78.63] | 40.38 [40.37, 40.38] | 40.42 [40.42, 40.45] | 45.38 [40.88, 51.72] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.53 [44.49, 44.57] | 47.94 [47.92, 47.95] | 49.09 [49.00, 49.16] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.74 [44.73, 44.75] | 48.04 [48.02, 48.06] | 49.11 [49.09, 49.13] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.37 [100.37, 100.38] | 100.41 [100.40, 100.41] | 100.46 [100.45, 100.89] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.36 [100.35, 100.36] | 100.39 [100.39, 100.39] | 100.48 [100.46, 100.49] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.36 [20.36, 20.38] | 20.40 [20.39, 20.42] | 20.54 [20.45, 20.84] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.36 [20.36, 20.36] | 20.39 [20.38, 20.45] | 20.46 [20.45, 21.49] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.37 [200.37, 200.38] | 200.41 [200.40, 200.41] | 200.50 [200.44, 200.83] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.36 [200.36, 200.36] | 200.39 [200.39, 200.39] | 200.48 [200.47, 200.53] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 392.28 [390.92, 395.90] | 100.00 [100.00, 100.00] | 5.67 [5.59, 5.69] | 9.21 [9.17, 9.37] | 11.14 [11.05, 11.28] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 443.38 [438.53, 457.70] | 100.00 [100.00, 100.00] | 4.89 [4.75, 4.91] | 7.54 [7.13, 7.70] | 8.68 [8.49, 9.11] |
| throughput-clean-base | base | our-tun | 3 | 439.34 [439.12, 443.38] | 100.00 [100.00, 100.00] | 4.97 [4.95, 5.05] | 7.58 [7.54, 7.63] | 8.74 [8.64, 8.80] |
| throughput-clean-base | base | upstream-tun | 3 | 534.16 [515.66, 537.64] | 100.00 [100.00, 100.00] | 3.82 [3.80, 3.96] | 6.04 [5.88, 6.29] | 7.16 [6.90, 7.69] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 1.440 [1.420, 1.500] | 18.0 [17.7, 18.7] | 393216.0 [387754.7, 409600.0] | — | — |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.610 [0.590, 0.610] | 7.6 [7.4, 7.6] | 166570.7 [161109.3, 166570.7] | — | — |
| carrier-udp-block-auto | our-tun | 3 | 3.820 [3.780, 4.140] | 14.7 [14.5, 15.9] | 341235.6 [337455.5, 369896.4] | 1668.0 [1663.2, 1673.0] | — |
| carrier-udp-block-auto | upstream-tun | 3 | 1.790 [1.760, 1.970] | 6.9 [6.8, 7.6] | 156616.2 [153883.5, 172244.6] | 1078.4 [1076.9, 1095.2] | — |
| jitter-20-adaptive | our-tun | 3 | 0.890 [0.810, 0.900] | 14.8 [13.5, 15.0] | 129615.6 [117964.8, 131072.0] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 0.950 [0.940, 1.000] | 15.8 [15.7, 16.7] | 138353.8 [136897.4, 145635.6] | — | — |
| jitter-40-adaptive | our-tun | 3 | 0.910 [0.810, 0.940] | 15.2 [13.5, 15.7] | 132528.4 [117964.8, 136897.4] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 1.010 [1.000, 1.020] | 16.8 [16.7, 17.0] | 147091.9 [145635.6, 148548.3] | — | — |
| loss-00-adaptive | our-tun | 3 | 1.190 [1.160, 1.220] | 14.9 [14.5, 15.2] | 129979.7 [126702.9, 133256.5] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 1.270 [1.260, 1.370] | 15.9 [15.7, 17.1] | 138717.9 [137625.6, 149640.5] | — | — |
| loss-01-adaptive | our-tun | 3 | 1.280 [1.230, 1.300] | 16.0 [15.4, 16.2] | 139810.1 [134348.8, 141994.7] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.370 [1.350, 1.430] | 17.1 [16.9, 17.9] | 149640.5 [147456.0, 156194.1] | — | — |
| loss-05-adaptive | our-tun | 3 | 1.270 [1.260, 1.390] | 15.9 [15.7, 17.4] | 138717.9 [137625.6, 151825.1] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.470 [1.450, 1.500] | 18.4 [18.1, 18.7] | 160563.2 [158378.7, 163840.0] | — | — |
| loss-10-adaptive | our-tun | 3 | 1.240 [1.240, 1.320] | 15.5 [15.5, 16.5] | 135441.1 [135441.1, 144179.2] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.550 [1.530, 1.650] | 19.4 [19.1, 20.6] | 169301.3 [167116.8, 180539.9] | — | — |
| loss-20-adaptive | our-tun | 3 | 1.250 [1.210, 1.270] | 15.6 [15.1, 15.9] | 136533.3 [132164.3, 138717.9] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.760 [0.840, 1.770] | 22.0 [10.5, 22.1] | 197201.3 [192238.9, 201262.2] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.140 [1.130, 1.330] | 9.5 [9.4, 11.1] | 181150.6 [179725.0, 211496.2] | 132.7 [128.3, 133.8] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.130 [1.100, 1.210] | 9.4 [9.2, 10.1] | 179528.9 [174730.9, 192273.9] | 121.9 [121.4, 122.6] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.290 [1.260, 1.560] | 9.2 [9.0, 11.1] | 205322.3 [200401.3, 248251.5] | 138.5 [131.8, 140.9] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 1.300 [1.280, 1.310] | 9.3 [9.1, 9.4] | 206688.0 [203212.4, 208240.0] | 122.4 [122.1, 123.1] | — |
| reorder-25-adaptive | our-tun | 3 | 0.940 [0.910, 0.960] | 15.7 [15.2, 16.0] | 136897.4 [132528.4, 139810.1] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 1.050 [1.040, 1.050] | 17.5 [17.3, 17.5] | 152917.3 [151461.0, 152917.3] | — | — |
| rtt-100-adaptive | our-tun | 3 | 0.950 [0.950, 1.000] | 15.8 [15.8, 16.7] | 138353.8 [138353.8, 145635.6] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 0.960 [0.940, 0.970] | 16.0 [15.7, 16.2] | 139810.1 [136897.4, 141266.5] | — | — |
| rtt-20-adaptive | our-tun | 3 | 0.930 [0.890, 0.980] | 15.5 [14.8, 16.3] | 135441.1 [129615.6, 142722.8] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 0.960 [0.940, 1.000] | 16.0 [15.7, 16.7] | 139810.1 [136897.4, 145635.6] | — | — |
| rtt-200-adaptive | our-tun | 3 | 0.930 [0.920, 0.940] | 15.5 [15.3, 15.7] | 135441.1 [133984.7, 136897.4] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 0.980 [0.980, 0.990] | 16.3 [16.3, 16.5] | 142722.8 [142722.8, 144179.2] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 18.470 [18.360, 18.550] | 230.9 [229.5, 231.9] | 49538.6 [48624.6, 49582.1] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.720 [18.690, 19.100] | 234.0 [233.6, 238.7] | 44761.0 [42818.0, 45167.7] | — | — |
| throughput-clean-base | our-tun | 3 | 18.720 [18.440, 18.800] | 234.0 [230.5, 235.0] | 44271.3 [44031.2, 44869.3] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.520 [18.090, 18.590] | 231.5 [226.1, 232.3] | 36354.4 [36250.5, 36784.0] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 0.780 [0.730, 3.360] | 9.7 [9.1, 42.0] | 212992.0 [199338.7, 917504.0] |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.810 [0.340, 1.200] | 10.1 [4.2, 15.0] | 221184.0 [92842.7, 327680.0] |
| carrier-udp-block-auto | our-tun | 3 | 6.130 [5.020, 6.160] | 23.6 [19.3, 23.7] | 547249.3 [448430.1, 550377.3] |
| carrier-udp-block-auto | upstream-tun | 3 | 2.230 [1.320, 6.340] | 8.6 [5.1, 24.4] | 194977.4 [115493.5, 554330.3] |
| jitter-20-adaptive | our-tun | 3 | 1.080 [0.990, 1.330] | 18.0 [16.5, 22.2] | 157286.4 [144179.2, 193695.3] |
| jitter-20-adaptive | upstream-tun | 3 | 1.030 [1.020, 1.110] | 17.2 [17.0, 18.5] | 150004.6 [148548.3, 161655.5] |
| jitter-40-adaptive | our-tun | 3 | 1.160 [1.050, 1.320] | 19.3 [17.5, 22.0] | 168937.2 [152917.3, 192238.9] |
| jitter-40-adaptive | upstream-tun | 3 | 1.130 [1.040, 1.330] | 18.8 [17.3, 22.2] | 164568.2 [151461.0, 193695.3] |
| loss-00-adaptive | our-tun | 3 | 5.050 [0.660, 8.110] | 63.1 [8.2, 101.4] | 551594.7 [72089.6, 885828.3] |
| loss-00-adaptive | upstream-tun | 3 | 0.360 [0.340, 9.190] | 4.5 [4.2, 114.9] | 39321.6 [37137.1, 1003793.1] |
| loss-01-adaptive | our-tun | 3 | 0.870 [0.810, 7.470] | 10.9 [10.1, 93.4] | 95027.2 [88473.6, 815923.2] |
| loss-01-adaptive | upstream-tun | 3 | 0.400 [0.230, 1.590] | 5.0 [2.9, 19.9] | 43690.7 [25122.1, 173670.4] |
| loss-05-adaptive | our-tun | 3 | 1.370 [1.240, 6.030] | 17.1 [15.5, 75.4] | 149640.5 [135441.1, 658636.8] |
| loss-05-adaptive | upstream-tun | 3 | 0.690 [0.520, 1.400] | 8.6 [6.5, 17.5] | 75366.4 [56797.9, 152917.3] |
| loss-10-adaptive | our-tun | 3 | 1.000 [0.900, 1.630] | 12.5 [11.2, 20.4] | 109226.7 [98304.0, 178039.5] |
| loss-10-adaptive | upstream-tun | 3 | 1.860 [1.530, 8.380] | 23.2 [19.1, 104.7] | 203161.6 [167116.8, 916924.1] |
| loss-20-adaptive | our-tun | 3 | 1.510 [1.470, 1.520] | 18.9 [18.4, 19.0] | 164932.3 [160563.2, 166024.5] |
| loss-20-adaptive | upstream-tun | 3 | 1.290 [0.930, 1.650] | 16.1 [11.6, 20.6] | 183831.7 [140902.4, 222826.0] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.110 [0.860, 2.620] | 9.2 [7.2, 21.8] | 176544.0 [136657.5, 416631.7] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.760 [0.530, 1.330] | 6.3 [4.4, 11.1] | 120723.2 [84219.1, 211304.0] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 4.810 [1.230, 6.150] | 34.4 [8.8, 43.9] | 765581.4 [195629.9, 978683.7] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 5.430 [0.450, 6.330] | 38.8 [3.2, 45.2] | 863162.9 [71545.9, 1004948.8] |
| reorder-25-adaptive | our-tun | 3 | 1.290 [1.020, 1.290] | 21.5 [17.0, 21.5] | 187869.9 [148548.3, 187869.9] |
| reorder-25-adaptive | upstream-tun | 3 | 1.130 [0.960, 1.320] | 18.8 [16.0, 22.0] | 164568.2 [139810.1, 192238.9] |
| rtt-100-adaptive | our-tun | 3 | 0.620 [0.560, 5.410] | 10.3 [9.3, 90.2] | 90294.0 [81555.9, 787888.4] |
| rtt-100-adaptive | upstream-tun | 3 | 0.330 [0.200, 3.970] | 5.5 [3.3, 66.2] | 48059.7 [29127.1, 578173.2] |
| rtt-20-adaptive | our-tun | 3 | 0.600 [0.440, 5.350] | 10.0 [7.3, 89.2] | 87381.3 [64079.6, 779150.2] |
| rtt-20-adaptive | upstream-tun | 3 | 0.870 [0.160, 0.930] | 14.5 [2.7, 15.5] | 126702.9 [23301.7, 135441.1] |
| rtt-200-adaptive | our-tun | 3 | 0.630 [0.470, 5.970] | 10.5 [7.8, 99.5] | 91750.4 [68448.7, 869444.3] |
| rtt-200-adaptive | upstream-tun | 3 | 0.290 [0.220, 1.020] | 4.8 [3.7, 17.0] | 42234.3 [32039.8, 148548.3] |
| throughput-clean-adaptive | our-tun | 3 | 24.880 [24.840, 24.950] | 311.0 [310.5, 311.9] | 66623.7 [65892.2, 66688.6] |
| throughput-clean-adaptive | upstream-tun | 3 | 25.360 [25.320, 25.820] | 317.0 [316.5, 322.7] | 60542.2 [58098.7, 61059.2] |
| throughput-clean-base | our-tun | 3 | 25.830 [25.550, 25.840] | 322.9 [319.4, 323.0] | 61085.8 [61008.5, 61671.5] |
| throughput-clean-base | upstream-tun | 3 | 26.190 [26.180, 26.250] | 327.3 [327.2, 328.1] | 51390.9 [51070.4, 53376.5] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| carrier-faketcp-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 166570.67 [161109.33, 166570.67] | 393216.00 [387754.67, 409600.00] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.84 [3.84, 3.84] | 3.84 [3.84, 3.84] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_max_ms | 41.39 [40.74, 42.73] | 57.66 [54.00, 58.05] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.39 [40.38, 40.39] | 40.47 [40.46, 40.48] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.42 [40.41, 40.42] | 40.52 [40.51, 40.56] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 40.51 [40.49, 40.64] | 40.76 [40.71, 41.48] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 7.62 [7.37, 7.62] | 18.00 [17.75, 18.75] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 156616.19 [153883.48, 172244.57] | 341235.63 [337455.50, 369896.44] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivered_mbps | 3.69 [3.69, 3.69] | 3.61 [3.61, 3.61] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivery_ratio | 0.96 [0.96, 0.96] | 0.94 [0.94, 0.94] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | echoes_after_fault | 7593.00 [7589.00, 7595.00] | 7385.00 [7380.00, 7389.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | recovery_ms | 1078.35 [1076.93, 1095.20] | 1667.98 [1663.20, 1672.96] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_max_ms | 81.50 [81.49, 81.50] | 151.94 [141.85, 169.42] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p50_ms | 40.38 [40.37, 40.40] | 40.47 [40.46, 40.50] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p95_ms | 40.41 [40.41, 40.44] | 40.52 [40.50, 40.56] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p99_ms | 40.54 [40.47, 40.56] | 40.74 [40.69, 40.74] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_bytes | 19962298.00 [19958595.00, 19969195.00] | 19978774.00 [19602707.00, 20263778.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_packets | 15598.00 [15598.00, 15610.00] | 15534.00 [15255.00, 15756.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | tunnel_cpu_pct | 6.88 [6.77, 7.58] | 14.69 [14.54, 15.92] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 138353.78 [136897.42, 145635.56] | 129615.64 [117964.80, 131072.00] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 159.82 [159.43, 160.26] | 160.23 [159.66, 161.02] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.20 [148.10, 148.75] | 147.89 [147.72, 148.15] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 155.05 [154.94, 155.28] | 154.52 [154.50, 155.25] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.20 [157.17, 157.25] | 156.72 [156.61, 157.45] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.83 [15.67, 16.67] | 14.83 [13.50, 15.00] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 147091.91 [145635.56, 148548.27] | 132528.36 [117964.80, 136897.42] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 239.87 [239.02, 239.91] | 239.20 [238.93, 239.41] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 223.03 [222.50, 223.18] | 222.25 [222.15, 222.43] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.45 [232.42, 232.78] | 232.04 [232.03, 232.34] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.42 [235.37, 236.03] | 235.10 [235.08, 235.31] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.83 [16.67, 17.00] | 15.17 [13.50, 15.67] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 138717.87 [137625.60, 149640.53] | 129979.73 [126702.93, 133256.53] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 122.76 [121.15, 123.02] | 125.96 [125.64, 126.34] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.35 [120.35, 120.37] | 120.38 [120.37, 120.38] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.38 [120.38, 120.41] | 120.40 [120.40, 120.41] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.48 [120.47, 120.49] | 120.48 [120.44, 120.85] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.87 [15.75, 17.12] | 14.87 [14.50, 15.25] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 149640.53 [147456.00, 156194.13] | 139810.13 [134348.80, 141994.67] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 250.62 [135.72, 265.61] | 141.07 [136.48, 141.32] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.36 [120.36, 120.36] | 120.37 [120.37, 120.38] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 128.04 [126.55, 128.27] | 127.19 [127.16, 128.34] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 134.52 [131.76, 134.84] | 132.71 [132.51, 133.55] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.12 [16.87, 17.87] | 16.00 [15.37, 16.25] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 160563.20 [158378.67, 163840.00] | 138717.87 [137625.60, 151825.07] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 272.59 [261.60, 639.34] | 268.44 [142.61, 279.73] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.64 [120.44, 121.65] | 122.05 [121.78, 122.46] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 133.64 [132.78, 158.12] | 133.97 [133.08, 135.09] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.41 [135.60, 195.50] | 139.72 [135.91, 140.22] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 18.37 [18.12, 18.75] | 15.87 [15.75, 17.37] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 169301.33 [167116.80, 180539.94] | 135441.07 [135441.07, 144179.20] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.58, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 552.48 [268.49, 651.11] | 282.32 [276.49, 295.27] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.78 [124.43, 127.49] | 125.50 [125.28, 127.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 157.43 [134.87, 183.13] | 135.01 [134.61, 139.20] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 195.73 [157.41, 279.88] | 145.48 [136.74, 146.80] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 19.37 [19.12, 20.62] | 15.50 [15.50, 16.50] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 197201.28 [192238.93, 201262.19] | 136533.33 [132164.27, 138717.87] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.41 [4.38, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.98 [0.46, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 658.50 [518.67, 914.57] | 153.83 [150.65, 283.54] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 129.87 [128.08, 159.75] | 128.87 [127.99, 129.96] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 196.07 [146.98, 299.44] | 137.05 [135.56, 139.06] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 321.33 [168.96, 547.11] | 138.96 [137.08, 141.18] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 22.00 [10.50, 22.12] | 15.62 [15.12, 15.87] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 179528.92 [174730.90, 192273.89] | 181150.61 [179724.98, 211496.22] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.40 [4.40, 4.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.92 [0.92, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3739.00 [3737.00, 3739.00] | 3740.00 [3738.00, 3740.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 121.87 [121.39, 122.59] | 132.69 [128.25, 133.84] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 151.64 [149.69, 154.30] | 153.85 [151.80, 161.77] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.36 [40.36, 40.38] | 40.38 [40.37, 40.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.40 [40.40, 40.42] | 40.43 [40.42, 40.47] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 41.78 [41.73, 44.37] | 54.02 [49.80, 56.28] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 9.42 [9.17, 10.08] | 9.50 [9.42, 11.08] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 206688.02 [203212.40, 208240.03] | 205322.26 [200401.31, 248251.47] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.77] | 3.77 [3.76, 3.77] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.78] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3738.00 [3736.00, 3741.00] | 3738.00 [3736.00, 3740.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.36 [122.06, 123.07] | 138.45 [131.80, 140.92] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 151.67 [147.75, 161.61] | 152.22 [149.52, 162.41] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.38 [40.37, 40.38] | 40.39 [40.38, 40.42] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.42 [40.42, 40.45] | 40.43 [40.42, 40.48] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 45.38 [40.88, 51.72] | 55.26 [49.74, 56.47] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 9.29 [9.14, 9.36] | 9.21 [9.00, 11.14] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 152917.33 [151460.98, 152917.33] | 136897.42 [132528.36, 139810.13] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.21 [50.19, 50.22] | 51.75 [50.52, 54.55] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.74 [44.73, 44.75] | 44.53 [44.49, 44.57] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 48.04 [48.02, 48.06] | 47.94 [47.92, 47.95] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.11 [49.09, 49.13] | 49.09 [49.00, 49.16] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 17.50 [17.33, 17.50] | 15.67 [15.17, 16.00] | below_baseline_range / improvement_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 139810.13 [136897.42, 141266.49] | 138353.78 [138353.78, 145635.56] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 100.99 [100.89, 101.02] | 105.92 [105.58, 106.74] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.36 [100.35, 100.36] | 100.37 [100.37, 100.38] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.39 [100.39, 100.39] | 100.41 [100.40, 100.41] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.48 [100.46, 100.49] | 100.46 [100.45, 100.89] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.00 [15.67, 16.17] | 15.83 [15.83, 16.67] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 139810.13 [136897.42, 145635.56] | 135441.07 [129615.64, 142722.84] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 22.30 [21.00, 25.66] | 25.39 [25.32, 26.71] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.36 [20.36, 20.36] | 20.36 [20.36, 20.38] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.39 [20.38, 20.45] | 20.40 [20.39, 20.42] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.46 [20.45, 21.49] | 20.54 [20.45, 20.84] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.00 [15.67, 16.67] | 15.50 [14.83, 16.33] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 142722.84 [142722.84, 144179.20] | 135441.07 [133984.71, 136897.42] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.23 [200.99, 201.36] | 206.32 [205.87, 206.55] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.36 [200.36, 200.36] | 200.37 [200.37, 200.38] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.39 [200.39, 200.39] | 200.41 [200.40, 200.41] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.48 [200.47, 200.53] | 200.50 [200.44, 200.83] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.33 [16.33, 16.50] | 15.50 [15.33, 15.67] | below_baseline_range / improvement_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 44761.03 [42818.04, 45167.72] | 49538.61 [48624.64, 49582.12] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 443.38 [438.53, 457.70] | 392.28 [390.92, 395.90] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 16.33 [13.47, 20.26] | 15.19 [13.91, 15.73] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 4.89 [4.75, 4.91] | 5.67 [5.59, 5.69] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 7.54 [7.13, 7.70] | 9.21 [9.17, 9.37] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 8.68 [8.49, 9.11] | 11.14 [11.05, 11.28] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 234.00 [233.62, 238.74] | 230.85 [229.49, 231.86] | below_baseline_range / improvement_signal |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 36354.42 [36250.45, 36784.05] | 44271.25 [44031.17, 44869.32] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 534.16 [515.66, 537.64] | 439.34 [439.12, 443.38] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 11.98 [10.13, 11.99] | 12.01 [11.42, 12.16] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 3.82 [3.80, 3.96] | 4.97 [4.95, 5.05] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 6.04 [5.88, 6.29] | 7.58 [7.54, 7.63] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 7.16 [6.90, 7.69] | 8.74 [8.64, 8.80] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 231.49 [226.12, 232.34] | 233.99 [230.49, 234.99] | overlapping_ranges / within_variance |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
