# Tsubasa parity benchmark report

Generated: 2026-12-27T05:51:02Z

- Suite: `netem`; rounds requested: 3; scenario count: 23
- Host: Linux 7.0.0-1024-azure x86_64 / x86_64; kernel: 7.0.0-1024-azure; CPU count: 4
- CPU model: AMD EPYC 9V45 96-Core Processor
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
| carrier-faketcp-adaptive | adaptive | our-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.38 [40.38, 40.38] | 40.45 [40.42, 40.45] | 41.14 [40.62, 41.29] |
| carrier-faketcp-adaptive | adaptive | upstream-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.31 [40.31, 40.32] | 40.35 [40.34, 40.43] | 40.80 [40.41, 40.85] |
| carrier-udp-block-auto | adaptive | our-tun | 3 | 0.89 [0.89, 0.89] | 23.07 [23.06, 23.07] | 40.35 [40.34, 40.36] | 40.40 [40.39, 40.64] | 40.70 [40.56, 41.51] |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.73] | 96.07 [96.04, 97.12] | 40.32 [40.31, 40.32] | 40.34 [40.33, 40.36] | 40.81 [40.63, 41.02] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.01 [147.99, 148.06] | 154.94 [154.55, 154.95] | 156.98 [156.67, 157.09] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.15 [148.12, 148.38] | 154.99 [154.89, 155.05] | 157.07 [157.05, 157.20] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.66 [221.86, 222.73] | 232.46 [232.15, 232.63] | 235.53 [235.06, 235.84] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 223.46 [222.71, 223.48] | 232.80 [232.48, 233.00] | 235.61 [235.21, 235.85] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.33 [120.33, 120.34] | 120.37 [120.37, 120.37] | 120.60 [120.56, 120.77] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.31 [120.31, 120.31] | 120.33 [120.33, 120.34] | 120.59 [120.58, 120.66] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.34 [120.34, 120.34] | 127.69 [127.49, 128.49] | 132.70 [132.66, 133.61] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.31 [120.31, 120.31] | 127.46 [127.19, 128.43] | 133.51 [132.47, 135.44] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.00 [121.96, 122.48] | 134.38 [133.38, 134.90] | 138.59 [136.34, 141.84] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 121.00 [120.61, 121.65] | 136.16 [132.74, 159.42] | 160.03 [135.51, 193.06] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 125.91 [125.21, 126.53] | 135.71 [134.59, 137.77] | 143.91 [141.00, 153.76] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [99.98, 100.00] | 124.55 [124.08, 125.14] | 140.07 [134.55, 159.83] | 169.04 [158.25, 200.06] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 132.50 [131.57, 132.86] | 143.15 [141.50, 143.40] | 145.18 [143.70, 145.42] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.56 [9.52, 9.60] | 99.61 [99.16, 100.00] | 129.36 [128.43, 129.54] | 195.05 [160.05, 199.36] | 381.22 [251.79, 506.78] |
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
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.39 [4.39, 4.40] | 91.48 [91.47, 91.67] | 40.34 [40.34, 40.34] | 40.37 [40.37, 40.38] | 46.20 [46.10, 51.30] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.63 [91.63, 91.65] | 40.31 [40.31, 40.31] | 40.34 [40.34, 40.36] | 41.80 [41.09, 42.29] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.76 [3.76, 3.77] | 78.37 [78.37, 78.47] | 40.34 [40.34, 40.34] | 40.37 [40.37, 40.38] | 44.55 [44.32, 48.29] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.78 [3.77, 3.78] | 78.67 [78.50, 78.67] | 40.31 [40.31, 40.32] | 40.34 [40.34, 40.39] | 53.60 [41.32, 55.62] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.48 [44.47, 44.55] | 47.92 [47.91, 47.93] | 49.02 [48.97, 49.07] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.62 [44.58, 44.63] | 47.95 [47.92, 47.99] | 49.01 [48.96, 49.12] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.34 [100.34, 100.34] | 100.38 [100.37, 100.38] | 100.65 [100.44, 100.99] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.31 [100.31, 100.31] | 100.33 [100.32, 100.36] | 100.41 [100.40, 100.72] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.33 [20.33, 20.34] | 20.41 [20.36, 21.17] | 21.17 [20.47, 21.78] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.31 [20.31, 20.31] | 20.33 [20.33, 20.41] | 20.41 [20.40, 20.95] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.34 [200.33, 200.34] | 200.38 [200.36, 200.49] | 200.86 [200.41, 201.03] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.31 [200.31, 200.31] | 200.32 [200.32, 200.33] | 200.49 [200.35, 200.53] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 419.19 [418.38, 444.25] | 100.00 [100.00, 100.00] | 5.24 [4.97, 5.27] | 8.78 [8.31, 8.95] | 10.61 [9.84, 10.91] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 595.73 [543.74, 612.86] | 100.00 [100.00, 100.00] | 3.68 [3.56, 4.01] | 5.70 [5.54, 6.49] | 6.78 [6.62, 8.29] |
| throughput-clean-base | base | our-tun | 3 | 483.02 [458.57, 490.74] | 100.00 [100.00, 100.00] | 4.58 [4.47, 4.80] | 7.34 [7.13, 7.89] | 8.76 [8.41, 9.62] |
| throughput-clean-base | base | upstream-tun | 3 | 708.33 [663.87, 708.40] | 100.00 [100.00, 100.00] | 2.93 [2.93, 3.16] | 4.69 [4.67, 5.07] | 5.58 [5.53, 6.05] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 2.100 [2.090, 2.130] | 26.2 [26.1, 26.6] | 573440.0 [570709.3, 581632.0] | — | — |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.400 [0.370, 0.420] | 5.0 [4.6, 5.2] | 109226.7 [101034.7, 114688.0] | — | — |
| carrier-udp-block-auto | our-tun | 3 | 1.810 [1.480, 1.830] | 7.0 [5.7, 7.0] | 659550.5 [539076.2, 666560.4] | — | — |
| carrier-udp-block-auto | upstream-tun | 3 | 1.220 [1.190, 1.230] | 4.7 [4.6, 4.7] | 106701.3 [102944.1, 107608.2] | 1084.0 [820.5, 1090.9] | — |
| jitter-20-adaptive | our-tun | 3 | 1.900 [1.520, 1.950] | 31.7 [25.3, 32.5] | 276707.6 [221366.0, 283989.3] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 0.670 [0.660, 0.690] | 11.2 [11.0, 11.5] | 97575.8 [96119.5, 100488.5] | — | — |
| jitter-40-adaptive | our-tun | 3 | 1.810 [1.500, 1.830] | 30.2 [25.0, 30.5] | 263600.4 [218453.3, 266513.1] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 0.680 [0.650, 0.740] | 11.3 [10.8, 12.3] | 99032.2 [94663.1, 107770.3] | — | — |
| loss-00-adaptive | our-tun | 3 | 2.640 [2.010, 2.700] | 33.0 [25.1, 33.7] | 288358.4 [219545.6, 294912.0] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 0.910 [0.900, 0.940] | 11.4 [11.2, 11.7] | 99396.3 [98304.0, 102673.1] | — | — |
| loss-01-adaptive | our-tun | 3 | 2.710 [2.700, 2.720] | 33.9 [33.7, 34.0] | 296004.3 [294912.0, 297096.5] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 0.980 [0.980, 1.000] | 12.2 [12.2, 12.5] | 107042.1 [107042.1, 109226.7] | — | — |
| loss-05-adaptive | our-tun | 3 | 2.610 [2.560, 2.740] | 32.6 [32.0, 34.2] | 285081.6 [279620.3, 299281.1] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.080 [1.040, 1.170] | 13.5 [13.0, 14.6] | 117964.8 [113595.7, 127795.2] | — | — |
| loss-10-adaptive | our-tun | 3 | 2.380 [1.810, 2.390] | 29.7 [22.6, 29.9] | 259959.5 [197700.3, 261051.7] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.110 [1.050, 1.150] | 13.9 [13.1, 14.4] | 121241.6 [114716.7, 125610.7] | — | — |
| loss-20-adaptive | our-tun | 3 | 2.460 [2.350, 2.470] | 30.7 [29.4, 30.9] | 268697.6 [256682.7, 269789.9] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.270 [1.200, 1.310] | 15.9 [15.0, 16.4] | 139889.4 [131072.0, 143643.6] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 2.130 [1.710, 2.150] | 17.7 [14.2, 17.9] | 338404.1 [272270.6, 342266.1] | 133.1 [132.8, 135.4] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.790 [0.790, 0.800] | 6.6 [6.6, 6.7] | 125557.0 [125534.2, 127146.4] | 122.3 [122.0, 122.6] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 2.220 [2.210, 2.250] | 15.9 [15.8, 16.1] | 353602.9 [352010.1, 357924.6] | 130.3 [129.5, 137.1] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.870 [0.860, 0.890] | 6.2 [6.1, 6.4] | 138347.2 [136459.0, 141219.2] | 122.4 [122.0, 122.7] | — |
| reorder-25-adaptive | our-tun | 3 | 1.940 [1.540, 1.970] | 32.3 [25.7, 32.8] | 282533.0 [224278.8, 286902.0] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 0.730 [0.710, 0.740] | 12.2 [11.8, 12.3] | 106314.0 [103401.2, 107770.3] | — | — |
| rtt-100-adaptive | our-tun | 3 | 1.660 [1.540, 2.000] | 27.7 [25.7, 33.3] | 241755.0 [224278.8, 291271.1] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 0.680 [0.630, 0.690] | 11.3 [10.5, 11.5] | 99032.2 [91750.4, 100488.5] | — | — |
| rtt-20-adaptive | our-tun | 3 | 2.160 [2.070, 2.250] | 36.0 [34.5, 37.5] | 314572.8 [301465.6, 327680.0] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 0.690 [0.680, 0.690] | 11.5 [11.3, 11.5] | 100488.5 [99032.2, 100488.5] | — | — |
| rtt-200-adaptive | our-tun | 3 | 2.040 [1.530, 2.060] | 34.0 [25.5, 34.3] | 297096.5 [222822.4, 300009.2] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 0.660 [0.640, 0.720] | 11.0 [10.7, 12.0] | 96119.5 [93206.8, 104857.6] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 20.370 [20.030, 20.410] | 254.6 [250.3, 255.1] | 50195.2 [48173.4, 50954.2] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.670 [17.950, 18.670] | 233.4 [224.4, 233.4] | 32861.7 [30711.9, 36004.0] | — | — |
| throughput-clean-base | our-tun | 3 | 20.350 [20.000, 20.440] | 254.4 [250.0, 255.5] | 44372.2 [43478.6, 45732.3] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.180 [18.170, 18.260] | 227.2 [227.1, 228.2] | 26909.5 [26897.5, 28841.1] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 2.200 [1.180, 4.530] | 27.5 [14.7, 56.6] | 600746.7 [322218.7, 1236992.0] |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.900 [0.240, 2.150] | 11.2 [3.0, 26.9] | 245760.0 [65536.0, 587093.3] |
| carrier-udp-block-auto | our-tun | 3 | 1.500 [1.260, 1.910] | 5.8 [4.8, 7.3] | 546361.0 [459134.6, 695699.7] |
| carrier-udp-block-auto | upstream-tun | 3 | 0.710 [0.630, 0.810] | 2.7 [2.4, 3.1] | 61420.4 [55116.4, 70842.6] |
| jitter-20-adaptive | our-tun | 3 | 2.030 [1.640, 2.140] | 33.8 [27.3, 35.7] | 295640.2 [238842.3, 311660.1] |
| jitter-20-adaptive | upstream-tun | 3 | 0.650 [0.630, 0.720] | 10.8 [10.5, 12.0] | 94663.1 [91750.4, 104857.6] |
| jitter-40-adaptive | our-tun | 3 | 2.130 [1.620, 7.420] | 35.5 [27.0, 123.7] | 310203.7 [235929.6, 1080615.8] |
| jitter-40-adaptive | upstream-tun | 3 | 0.700 [0.610, 0.970] | 11.7 [10.2, 16.2] | 101944.9 [88837.7, 141266.5] |
| loss-00-adaptive | our-tun | 3 | 0.670 [0.500, 1.160] | 8.4 [6.2, 14.5] | 73181.9 [54613.3, 126702.9] |
| loss-00-adaptive | upstream-tun | 3 | 0.330 [0.320, 0.480] | 4.1 [4.0, 6.0] | 36044.8 [34952.5, 52428.8] |
| loss-01-adaptive | our-tun | 3 | 0.560 [0.500, 0.730] | 7.0 [6.2, 9.1] | 61166.9 [54613.3, 79735.5] |
| loss-01-adaptive | upstream-tun | 3 | 0.230 [0.150, 0.600] | 2.9 [1.9, 7.5] | 25122.1 [16384.0, 65536.0] |
| loss-05-adaptive | our-tun | 3 | 1.810 [0.680, 16.780] | 22.6 [8.5, 209.7] | 197700.3 [74274.1, 1832823.5] |
| loss-05-adaptive | upstream-tun | 3 | 0.490 [0.490, 0.650] | 6.1 [6.1, 8.1] | 53521.1 [53521.1, 70997.3] |
| loss-10-adaptive | our-tun | 3 | 1.250 [0.860, 1.280] | 15.6 [10.7, 16.0] | 136533.3 [93934.9, 139810.1] |
| loss-10-adaptive | upstream-tun | 3 | 0.530 [0.450, 0.690] | 6.6 [5.6, 8.6] | 57904.6 [49152.0, 75366.4] |
| loss-20-adaptive | our-tun | 3 | 1.670 [1.560, 1.980] | 20.9 [19.5, 24.7] | 182408.5 [170393.6, 216268.8] |
| loss-20-adaptive | upstream-tun | 3 | 1.150 [0.920, 1.600] | 14.4 [11.5, 20.0] | 126671.5 [100879.4, 174762.7] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.420 [0.740, 6.690] | 11.8 [6.2, 55.7] | 226096.0 [117567.6, 1065004.8] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.610 [0.290, 1.440] | 5.1 [2.4, 12.0] | 96949.1 [46082.2, 228863.4] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 0.860 [0.770, 0.890] | 6.1 [5.5, 6.4] | 136981.3 [122646.1, 141579.1] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.630 [0.440, 0.740] | 4.5 [3.1, 5.3] | 99964.1 [69968.7, 117418.2] |
| reorder-25-adaptive | our-tun | 3 | 2.100 [1.560, 2.130] | 35.0 [26.0, 35.5] | 305834.7 [227191.5, 310203.7] |
| reorder-25-adaptive | upstream-tun | 3 | 0.770 [0.740, 0.780] | 12.8 [12.3, 13.0] | 112139.4 [107770.3, 113595.7] |
| rtt-100-adaptive | our-tun | 3 | 0.760 [0.550, 4.850] | 12.7 [9.2, 80.8] | 110683.0 [80099.6, 706332.4] |
| rtt-100-adaptive | upstream-tun | 3 | 0.270 [0.200, 0.290] | 4.5 [3.3, 4.8] | 39321.6 [29127.1, 42234.3] |
| rtt-20-adaptive | our-tun | 3 | 0.460 [0.450, 1.070] | 7.7 [7.5, 17.8] | 66992.4 [65536.0, 155830.0] |
| rtt-20-adaptive | upstream-tun | 3 | 0.480 [0.230, 0.830] | 8.0 [3.8, 13.8] | 69905.1 [33496.2, 120877.5] |
| rtt-200-adaptive | our-tun | 3 | 0.480 [0.260, 0.570] | 8.0 [4.3, 9.5] | 69905.1 [37865.2, 83012.3] |
| rtt-200-adaptive | upstream-tun | 3 | 0.400 [0.110, 1.530] | 6.7 [1.8, 25.5] | 58254.2 [16019.9, 222822.4] |
| throughput-clean-adaptive | our-tun | 3 | 25.010 [24.660, 25.280] | 312.6 [308.2, 316.0] | 61798.0 [59668.0, 62560.9] |
| throughput-clean-adaptive | upstream-tun | 3 | 24.230 [23.900, 24.690] | 302.9 [298.7, 308.6] | 43457.7 [40892.1, 46726.1] |
| throughput-clean-base | our-tun | 3 | 25.560 [25.040, 25.600] | 319.5 [313.0, 320.0] | 55487.0 [54695.5, 57256.8] |
| throughput-clean-base | upstream-tun | 3 | 25.170 [25.050, 25.370] | 314.6 [313.1, 317.1] | 37259.7 [37078.2, 40071.2] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| carrier-faketcp-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 109226.67 [101034.67, 114688.00] | 573440.00 [570709.33, 581632.00] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.84 [3.84, 3.84] | 3.84 [3.84, 3.84] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_max_ms | 41.37 [40.63, 41.91] | 50.44 [50.06, 51.11] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.31 [40.31, 40.32] | 40.38 [40.38, 40.38] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.35 [40.34, 40.43] | 40.45 [40.42, 40.45] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 40.80 [40.41, 40.85] | 41.14 [40.62, 41.29] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 5.00 [4.62, 5.25] | 26.25 [26.12, 26.62] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 106701.26 [102944.05, 107608.17] | 659550.51 [539076.17, 666560.40] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivered_mbps | 3.69 [3.69, 3.73] | 0.89 [0.89, 0.89] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivery_ratio | 0.96 [0.96, 0.97] | 0.23 [0.23, 0.23] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | echoes_after_fault | 7592.00 [7590.00, 7700.00] | 0.00 [0.00, 0.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_max_ms | 80.36 [80.34, 345.29] | 50.17 [50.09, 50.95] | below_baseline_range / improvement_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p50_ms | 40.32 [40.31, 40.32] | 40.35 [40.34, 40.36] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p95_ms | 40.34 [40.33, 40.36] | 40.40 [40.39, 40.64] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p99_ms | 40.81 [40.63, 41.02] | 40.70 [40.56, 41.51] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_bytes | 19961183.00 [19960884.00, 20116664.00] | 1650.00 [1650.00, 1650.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_packets | 15600.00 [15596.00, 15698.00] | 22.00 [22.00, 22.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tunnel_cpu_pct | 4.69 [4.58, 4.73] | 6.96 [5.69, 7.04] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 97575.82 [96119.47, 100488.53] | 276707.56 [221366.04, 283989.33] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 159.83 [159.45, 160.08] | 159.85 [159.08, 160.50] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.15 [148.12, 148.38] | 148.01 [147.99, 148.06] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 154.99 [154.89, 155.05] | 154.94 [154.55, 154.95] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.07 [157.05, 157.20] | 156.98 [156.67, 157.09] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.17 [11.00, 11.50] | 31.67 [25.33, 32.50] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 99032.18 [94663.11, 107770.31] | 263600.36 [218453.33, 266513.07] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 238.70 [238.70, 239.56] | 239.16 [239.02, 240.14] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 223.46 [222.71, 223.48] | 222.66 [221.86, 222.73] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.80 [232.48, 233.00] | 232.46 [232.15, 232.63] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.61 [235.21, 235.85] | 235.53 [235.06, 235.84] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.33 [10.83, 12.33] | 30.17 [25.00, 30.50] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 99396.27 [98304.00, 102673.07] | 288358.40 [219545.60, 294912.00] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 121.34 [121.14, 122.66] | 124.94 [124.65, 125.59] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.31 [120.31, 120.31] | 120.33 [120.33, 120.34] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.33 [120.33, 120.34] | 120.37 [120.37, 120.37] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.59 [120.58, 120.66] | 120.60 [120.56, 120.77] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.37 [11.25, 11.75] | 33.00 [25.12, 33.75] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 107042.13 [107042.13, 109226.67] | 296004.27 [294912.00, 297096.53] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 259.50 [135.89, 274.55] | 144.81 [136.85, 277.78] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.31 [120.31, 120.31] | 120.34 [120.34, 120.34] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 127.46 [127.19, 128.43] | 127.69 [127.49, 128.49] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 133.51 [132.47, 135.44] | 132.70 [132.66, 133.61] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.25 [12.25, 12.50] | 33.87 [33.75, 34.00] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 117964.80 [113595.73, 127795.20] | 285081.60 [279620.27, 299281.07] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 259.53 [256.62, 303.06] | 278.83 [148.48, 280.79] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 121.00 [120.61, 121.65] | 122.00 [121.96, 122.48] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 136.16 [132.74, 159.42] | 134.38 [133.38, 134.90] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 160.03 [135.51, 193.06] | 138.59 [136.34, 141.84] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.50 [13.00, 14.62] | 32.62 [32.00, 34.25] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 121241.60 [114716.68, 125610.67] | 259959.47 [197700.27, 261051.73] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 515.59 [294.29, 638.94] | 279.70 [279.57, 371.46] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.55 [124.08, 125.14] | 125.91 [125.21, 126.53] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 140.07 [134.55, 159.83] | 135.71 [134.59, 137.77] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 169.04 [158.25, 200.06] | 143.91 [141.00, 153.76] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.87 [13.12, 14.37] | 29.75 [22.62, 29.87] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 139889.44 [131072.00, 143643.55] | 268697.60 [256682.67, 269789.87] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.56 [9.52, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [0.99, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 637.34 [535.10, 679.58] | 173.08 [154.30, 173.45] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 129.36 [128.43, 129.54] | 132.50 [131.57, 132.86] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 195.05 [160.05, 199.36] | 143.15 [141.50, 143.40] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 381.22 [251.79, 506.78] | 145.18 [143.70, 145.42] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.87 [15.00, 16.37] | 30.75 [29.37, 30.87] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 125557.03 [125534.19, 127146.36] | 338404.07 [272270.55, 342266.11] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.39 [4.39, 4.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.91 [0.91, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3741.00 [3740.00, 3742.00] | 3740.00 [3739.00, 3740.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.25 [121.99, 122.65] | 133.06 [132.78, 135.39] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 147.56 [145.78, 150.24] | 154.17 [144.98, 161.26] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.31 [40.31, 40.31] | 40.34 [40.34, 40.34] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.34 [40.34, 40.36] | 40.37 [40.37, 40.38] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 41.80 [41.09, 42.29] | 46.20 [46.10, 51.30] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 6.58 [6.58, 6.67] | 17.75 [14.25, 17.92] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 138347.15 [136458.96, 141219.15] | 353602.92 [352010.11, 357924.63] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.78 [3.77, 3.78] | 3.76 [3.76, 3.77] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.78] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3739.00 [3739.00, 3740.00] | 3741.00 [3741.00, 3743.00] | above_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.37 [122.02, 122.67] | 130.32 [129.49, 137.10] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 163.54 [145.69, 165.52] | 129.97 [129.89, 151.10] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.31 [40.31, 40.32] | 40.34 [40.34, 40.34] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.34 [40.34, 40.39] | 40.37 [40.37, 40.38] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 53.60 [41.32, 55.62] | 44.55 [44.32, 48.29] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 6.21 [6.14, 6.36] | 15.86 [15.79, 16.07] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 106313.96 [103401.24, 107770.31] | 282532.98 [224278.76, 286902.04] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.27 [50.23, 50.29] | 53.06 [51.25, 53.66] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.62 [44.58, 44.63] | 44.48 [44.47, 44.55] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 47.95 [47.92, 47.99] | 47.92 [47.91, 47.93] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.01 [48.96, 49.12] | 49.02 [48.97, 49.07] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.17 [11.83, 12.33] | 32.33 [25.67, 32.83] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 99032.18 [91750.40, 100488.53] | 241755.02 [224278.76, 291271.11] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 101.14 [100.86, 101.45] | 104.78 [104.77, 104.83] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.31 [100.31, 100.31] | 100.34 [100.34, 100.34] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.33 [100.32, 100.36] | 100.38 [100.37, 100.38] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.41 [100.40, 100.72] | 100.65 [100.44, 100.99] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.33 [10.50, 11.50] | 27.67 [25.67, 33.33] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 100488.53 [99032.18, 100488.53] | 314572.80 [301465.60, 327680.00] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 20.94 [20.86, 21.74] | 25.22 [24.74, 25.60] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.31 [20.31, 20.31] | 20.33 [20.33, 20.34] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.33 [20.33, 20.41] | 20.41 [20.36, 21.17] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.41 [20.40, 20.95] | 21.17 [20.47, 21.78] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.50 [11.33, 11.50] | 36.00 [34.50, 37.50] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 96119.47 [93206.76, 104857.60] | 297096.53 [222822.40, 300009.24] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.13 [201.00, 202.45] | 204.78 [204.59, 206.98] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.31 [200.31, 200.31] | 200.34 [200.33, 200.34] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.32 [200.32, 200.33] | 200.38 [200.36, 200.49] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.49 [200.35, 200.53] | 200.86 [200.41, 201.03] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.00 [10.67, 12.00] | 34.00 [25.50, 34.33] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 32861.71 [30711.87, 36004.00] | 50195.25 [48173.44, 50954.20] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 595.73 [543.74, 612.86] | 419.19 [418.38, 444.25] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 12.04 [10.79, 15.40] | 16.67 [13.98, 17.07] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 3.68 [3.56, 4.01] | 5.24 [4.97, 5.27] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 5.70 [5.54, 6.49] | 8.78 [8.31, 8.95] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 6.78 [6.62, 8.29] | 10.61 [9.84, 10.91] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 233.37 [224.37, 233.37] | 254.62 [250.35, 255.12] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 26909.47 [26897.45, 28841.12] | 44372.21 [43478.61, 45732.27] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 708.33 [663.87, 708.40] | 483.02 [458.57, 490.74] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 8.79 [7.61, 9.10] | 13.22 [12.11, 13.92] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 2.93 [2.93, 3.16] | 4.58 [4.47, 4.80] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 4.69 [4.67, 5.07] | 7.34 [7.13, 7.89] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 5.58 [5.53, 6.05] | 8.76 [8.41, 9.62] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 227.25 [227.12, 228.25] | 254.35 [250.00, 255.50] | above_baseline_range / regression_signal |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
