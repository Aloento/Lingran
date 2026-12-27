# Tsubasa parity benchmark report

Generated: 2026-12-27T10:33:25Z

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
| carrier-faketcp-adaptive | adaptive | our-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.34 [40.34, 40.34] | 40.38 [40.37, 40.38] | 40.48 [40.45, 40.71] |
| carrier-faketcp-adaptive | adaptive | upstream-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.32 [40.32, 40.33] | 40.35 [40.35, 40.36] | 40.49 [40.49, 40.60] |
| carrier-udp-block-auto | adaptive | our-tun | 3 | 3.61 [3.61, 3.61] | 94.03 [94.02, 94.10] | 40.33 [40.33, 40.34] | 40.38 [40.37, 40.38] | 40.99 [40.85, 41.14] |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.69] | 96.08 [96.04, 96.12] | 40.33 [40.32, 40.33] | 40.36 [40.36, 40.37] | 40.68 [40.61, 40.75] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 147.76 [147.66, 148.21] | 154.92 [154.84, 154.98] | 157.17 [157.16, 157.28] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.48 [148.35, 148.52] | 154.97 [154.92, 155.26] | 156.90 [156.90, 157.42] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.00 [221.86, 222.54] | 231.72 [231.44, 232.62] | 234.80 [234.75, 236.11] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.00 [221.77, 222.49] | 232.11 [232.11, 232.38] | 235.21 [235.21, 235.57] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.32 [120.31, 120.32] | 120.36 [120.34, 120.37] | 120.87 [120.61, 120.88] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.31 [120.31, 120.32] | 120.35 [120.34, 120.36] | 120.61 [120.44, 120.67] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.32 [120.32, 120.32] | 127.48 [127.48, 128.54] | 134.46 [133.56, 134.47] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.32 [120.31, 120.32] | 126.45 [126.12, 127.50] | 132.81 [131.86, 133.43] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.30 [121.44, 122.44] | 133.70 [133.65, 134.66] | 136.84 [136.81, 146.54] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.65 [120.61, 120.67] | 133.14 [132.50, 134.59] | 143.40 [134.69, 160.08] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 125.21 [124.54, 125.82] | 135.11 [133.90, 138.28] | 151.11 [135.86, 154.80] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.69 [124.48, 126.80] | 143.65 [134.62, 177.46] | 177.35 [154.33, 267.63] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 129.30 [127.94, 130.45] | 139.57 [136.12, 139.76] | 145.03 [141.48, 147.13] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.56 [0.00, 9.60] | 99.56 [0.00, 100.00] | 127.90 [127.68, 128.11] | 148.14 [136.25, 160.04] | 207.32 [161.07, 253.56] |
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
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.39 [4.39, 4.40] | 91.43 [91.40, 91.62] | 40.32 [40.32, 40.32] | 40.37 [40.36, 40.40] | 45.31 [44.68, 53.59] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.65 [91.62, 91.65] | 40.33 [40.33, 40.33] | 40.39 [40.36, 40.44] | 43.65 [41.62, 45.63] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.76 [3.76, 3.76] | 78.39 [78.36, 78.39] | 40.32 [40.32, 40.34] | 40.37 [40.36, 40.40] | 46.87 [45.20, 47.73] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.78 [3.77, 3.78] | 78.66 [78.54, 78.66] | 40.32 [40.32, 40.33] | 40.37 [40.36, 40.44] | 53.65 [41.65, 53.66] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.53 [44.43, 44.58] | 48.03 [47.96, 48.10] | 49.24 [49.11, 49.33] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.65 [44.64, 44.72] | 47.92 [47.90, 48.04] | 49.04 [48.96, 49.08] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.31 [100.31, 100.33] | 100.34 [100.34, 100.36] | 100.67 [100.47, 100.91] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.32 [100.31, 100.32] | 100.37 [100.35, 100.41] | 100.52 [100.51, 100.77] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.31 [20.31, 20.32] | 20.35 [20.35, 20.36] | 20.95 [20.45, 21.31] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.32 [20.31, 20.33] | 20.34 [20.34, 20.37] | 20.57 [20.48, 20.87] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.32 [200.32, 200.32] | 200.39 [200.35, 200.51] | 200.91 [200.61, 200.95] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.32 [200.32, 200.32] | 200.35 [200.34, 200.38] | 200.60 [200.44, 200.62] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 525.36 [504.72, 546.89] | 100.00 [100.00, 100.00] | 4.18 [3.98, 4.37] | 7.00 [6.78, 7.34] | 8.61 [8.49, 9.04] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 540.57 [540.48, 543.70] | 100.00 [100.00, 100.00] | 4.08 [4.05, 4.09] | 6.34 [6.28, 6.38] | 7.44 [7.44, 7.66] |
| throughput-clean-base | base | our-tun | 3 | 574.47 [565.54, 595.80] | 100.00 [100.00, 100.00] | 3.83 [3.69, 3.90] | 5.91 [5.77, 6.04] | 6.96 [6.64, 7.12] |
| throughput-clean-base | base | upstream-tun | 3 | 669.40 [611.96, 698.90] | 100.00 [100.00, 100.00] | 3.14 [2.98, 3.39] | 4.93 [4.71, 5.67] | 5.85 [5.76, 6.94] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 0.570 [0.570, 0.570] | 7.1 [7.1, 7.1] | 155648.0 [155648.0, 155648.0] | — | — |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.420 [0.410, 0.440] | 5.2 [5.1, 5.5] | 114688.0 [111957.3, 120149.3] | — | — |
| carrier-udp-block-auto | our-tun | 3 | 1.730 [1.680, 1.740] | 6.7 [6.5, 6.7] | 154601.9 [150118.3, 155368.4] | 1667.3 [1666.0, 1675.9] | — |
| carrier-udp-block-auto | upstream-tun | 3 | 1.390 [1.340, 1.410] | 5.3 [5.2, 5.4] | 121508.7 [117231.7, 123306.3] | 1083.3 [1070.7, 1091.6] | — |
| jitter-20-adaptive | our-tun | 3 | 0.650 [0.640, 0.700] | 10.8 [10.7, 11.7] | 94663.1 [93206.8, 101944.9] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 0.760 [0.710, 0.830] | 12.7 [11.8, 13.8] | 110683.0 [103401.2, 120877.5] | — | — |
| jitter-40-adaptive | our-tun | 3 | 0.640 [0.600, 0.650] | 10.7 [10.0, 10.8] | 93206.8 [87381.3, 94663.1] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 0.810 [0.720, 0.830] | 13.5 [12.0, 13.8] | 117964.8 [104857.6, 120877.5] | — | — |
| loss-00-adaptive | our-tun | 3 | 0.870 [0.840, 0.870] | 10.9 [10.5, 10.9] | 95027.2 [91750.4, 95027.2] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 0.960 [0.950, 1.020] | 12.0 [11.9, 12.7] | 104857.6 [103765.3, 111411.2] | — | — |
| loss-01-adaptive | our-tun | 3 | 0.880 [0.850, 0.910] | 11.0 [10.6, 11.4] | 96119.5 [92842.7, 99396.3] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.120 [1.010, 1.130] | 14.0 [12.6, 14.1] | 122333.9 [110318.9, 123426.1] | — | — |
| loss-05-adaptive | our-tun | 3 | 0.910 [0.900, 1.030] | 11.4 [11.2, 12.9] | 99396.3 [98304.0, 112503.5] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.200 [1.160, 1.210] | 15.0 [14.5, 15.1] | 131072.0 [126702.9, 132164.3] | — | — |
| loss-10-adaptive | our-tun | 3 | 0.990 [0.980, 1.000] | 12.4 [12.2, 12.5] | 108134.4 [107042.1, 109226.7] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.290 [1.270, 1.340] | 16.1 [15.9, 16.7] | 140902.4 [138717.9, 146363.7] | — | — |
| loss-20-adaptive | our-tun | 3 | 0.950 [0.950, 0.970] | 11.9 [11.9, 12.1] | 103765.3 [103765.3, 105949.9] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.320 [0.000, 1.460] | 16.5 [0.0, 18.2] | 152141.8 [144812.8, 159470.9] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.830 [0.820, 0.890] | 6.9 [6.8, 7.4] | 132251.1 [130610.1, 141476.1] | 131.1 [128.6, 135.7] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.950 [0.910, 0.990] | 7.9 [7.6, 8.2] | 150958.8 [144655.3, 157315.0] | 121.8 [121.4, 122.7] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 0.960 [0.880, 0.980] | 6.9 [6.3, 7.0] | 152881.5 [140192.5, 156066.5] | 136.6 [124.7, 138.6] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.980 [0.940, 0.980] | 7.0 [6.7, 7.0] | 155528.0 [149179.9, 155754.3] | 122.0 [121.3, 122.1] | — |
| reorder-25-adaptive | our-tun | 3 | 0.700 [0.700, 0.760] | 11.7 [11.7, 12.7] | 101944.9 [101944.9, 110683.0] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 0.810 [0.780, 0.870] | 13.5 [13.0, 14.5] | 117964.8 [113595.7, 126702.9] | — | — |
| rtt-100-adaptive | our-tun | 3 | 0.640 [0.620, 0.710] | 10.7 [10.3, 11.8] | 93206.8 [90294.0, 103401.2] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 0.760 [0.700, 0.770] | 12.7 [11.7, 12.8] | 110683.0 [101944.9, 112139.4] | — | — |
| rtt-20-adaptive | our-tun | 3 | 0.660 [0.650, 0.670] | 11.0 [10.8, 11.2] | 96119.5 [94663.1, 97575.8] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 0.730 [0.700, 0.810] | 12.2 [11.7, 13.5] | 106314.0 [101944.9, 117964.8] | — | — |
| rtt-200-adaptive | our-tun | 3 | 0.660 [0.630, 0.710] | 11.0 [10.5, 11.8] | 96119.5 [91750.4, 103401.2] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 0.770 [0.750, 0.790] | 12.8 [12.5, 13.2] | 112139.4 [109226.7, 115052.1] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 18.150 [18.120, 18.210] | 226.9 [226.5, 227.6] | 36165.3 [34800.1, 37831.6] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 19.030 [18.950, 19.180] | 237.9 [236.9, 239.7] | 36909.8 [36545.4, 37210.2] | — | — |
| throughput-clean-base | our-tun | 3 | 18.370 [18.360, 18.560] | 229.6 [229.5, 232.0] | 33876.9 [32330.0, 34038.9] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.350 [17.960, 18.620] | 229.4 [224.5, 232.7] | 29166.8 [27530.0, 30772.7] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 0.480 [0.450, 0.610] | 6.0 [5.6, 7.6] | 131072.0 [122880.0, 166570.7] |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.330 [0.270, 1.800] | 4.1 [3.4, 22.5] | 90112.0 [73728.0, 491520.0] |
| carrier-udp-block-auto | our-tun | 3 | 1.710 [1.360, 2.110] | 6.6 [5.2, 8.1] | 152814.6 [121437.4, 188541.4] |
| carrier-udp-block-auto | upstream-tun | 3 | 0.960 [0.880, 4.390] | 3.7 [3.4, 16.9] | 83919.6 [76957.1, 384064.9] |
| jitter-20-adaptive | our-tun | 3 | 1.500 [0.940, 6.530] | 25.0 [15.7, 108.8] | 218453.3 [136897.4, 951000.2] |
| jitter-20-adaptive | upstream-tun | 3 | 0.820 [0.790, 0.820] | 13.7 [13.2, 13.7] | 119421.2 [115052.1, 119421.2] |
| jitter-40-adaptive | our-tun | 3 | 0.860 [0.790, 0.970] | 14.3 [13.2, 16.2] | 125246.6 [115052.1, 141266.5] |
| jitter-40-adaptive | upstream-tun | 3 | 0.960 [0.870, 3.240] | 16.0 [14.5, 54.0] | 139810.1 [126702.9, 471859.2] |
| loss-00-adaptive | our-tun | 3 | 0.520 [0.460, 0.710] | 6.5 [5.7, 8.9] | 56797.9 [50244.3, 77550.9] |
| loss-00-adaptive | upstream-tun | 3 | 0.500 [0.220, 1.010] | 6.2 [2.7, 12.6] | 54613.3 [24029.9, 110318.9] |
| loss-01-adaptive | our-tun | 3 | 0.610 [0.590, 6.850] | 7.6 [7.4, 85.6] | 66628.3 [64443.7, 748202.7] |
| loss-01-adaptive | upstream-tun | 3 | 0.340 [0.150, 0.870] | 4.2 [1.9, 10.9] | 37137.1 [16384.0, 95027.2] |
| loss-05-adaptive | our-tun | 3 | 0.900 [0.570, 1.700] | 11.2 [7.1, 21.2] | 98304.0 [62259.2, 185685.3] |
| loss-05-adaptive | upstream-tun | 3 | 1.230 [1.150, 1.300] | 15.4 [14.4, 16.2] | 134348.8 [125610.7, 141994.7] |
| loss-10-adaptive | our-tun | 3 | 0.830 [0.690, 1.210] | 10.4 [8.6, 15.1] | 90658.1 [75366.4, 132164.3] |
| loss-10-adaptive | upstream-tun | 3 | 2.970 [1.010, 8.050] | 37.1 [12.6, 100.6] | 324403.2 [110318.9, 879274.7] |
| loss-20-adaptive | our-tun | 3 | 1.190 [1.130, 1.430] | 14.9 [14.1, 17.9] | 129979.7 [123426.1, 156194.1] |
| loss-20-adaptive | upstream-tun | 3 | 0.660 [0.180, 0.740] | 8.2 [2.2, 9.2] | 76617.1 [72406.4, 80827.7] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.730 [0.540, 1.180] | 6.1 [4.5, 9.8] | 116042.2 [86042.9, 187951.1] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.020 [0.440, 5.420] | 8.5 [3.7, 45.2] | 162082.1 [69917.8, 861573.3] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.260 [0.900, 4.810] | 9.0 [6.4, 34.4] | 200657.0 [143378.7, 766000.0] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.530 [0.380, 0.630] | 3.8 [2.7, 4.5] | 84112.1 [60394.5, 99982.3] |
| reorder-25-adaptive | our-tun | 3 | 0.960 [0.850, 0.990] | 16.0 [14.2, 16.5] | 139810.1 [123790.2, 144179.2] |
| reorder-25-adaptive | upstream-tun | 3 | 0.860 [0.720, 1.030] | 14.3 [12.0, 17.2] | 125246.6 [104857.6, 150004.6] |
| rtt-100-adaptive | our-tun | 3 | 0.440 [0.400, 5.410] | 7.3 [6.7, 90.2] | 64079.6 [58254.2, 787888.4] |
| rtt-100-adaptive | upstream-tun | 3 | 1.070 [0.260, 1.430] | 17.8 [4.3, 23.8] | 155830.0 [37865.2, 208258.8] |
| rtt-20-adaptive | our-tun | 3 | 0.480 [0.390, 1.870] | 8.0 [6.5, 31.2] | 69905.1 [56797.9, 272338.5] |
| rtt-20-adaptive | upstream-tun | 3 | 0.650 [0.230, 6.190] | 10.8 [3.8, 103.2] | 94663.1 [33496.2, 901484.1] |
| rtt-200-adaptive | our-tun | 3 | 0.560 [0.390, 0.720] | 9.3 [6.5, 12.0] | 81555.9 [56797.9, 104857.6] |
| rtt-200-adaptive | upstream-tun | 3 | 0.320 [0.130, 0.360] | 5.3 [2.2, 6.0] | 46603.4 [18932.6, 52428.8] |
| throughput-clean-adaptive | our-tun | 3 | 24.250 [24.160, 24.300] | 303.1 [302.0, 303.7] | 48400.0 [46591.8, 50192.9] |
| throughput-clean-adaptive | upstream-tun | 3 | 24.820 [24.800, 24.910] | 310.2 [310.0, 311.4] | 48139.8 [47827.2, 48326.7] |
| throughput-clean-base | our-tun | 3 | 25.120 [25.020, 25.150] | 314.0 [312.7, 314.4] | 45905.4 [44033.6, 46571.7] |
| throughput-clean-base | upstream-tun | 3 | 25.400 [25.400, 25.660] | 317.5 [317.5, 320.7] | 40194.5 [38106.9, 43520.4] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| carrier-faketcp-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 114688.00 [111957.33, 120149.33] | 155648.00 [155648.00, 155648.00] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.84 [3.84, 3.84] | 3.84 [3.84, 3.84] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_max_ms | 41.38 [41.15, 41.42] | 51.40 [51.34, 51.82] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.32 [40.32, 40.33] | 40.34 [40.34, 40.34] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.35 [40.35, 40.36] | 40.38 [40.37, 40.38] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 40.49 [40.49, 40.60] | 40.48 [40.45, 40.71] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 5.25 [5.12, 5.50] | 7.12 [7.12, 7.12] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 121508.66 [117231.66, 123306.33] | 154601.87 [150118.25, 155368.40] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivered_mbps | 3.69 [3.69, 3.69] | 3.61 [3.61, 3.61] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivery_ratio | 0.96 [0.96, 0.96] | 0.94 [0.94, 0.94] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | echoes_after_fault | 7595.00 [7589.00, 7597.00] | 7378.00 [7378.00, 7387.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | recovery_ms | 1083.34 [1070.74, 1091.56] | 1667.28 [1665.98, 1675.93] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_max_ms | 80.42 [80.38, 81.47] | 132.34 [131.03, 160.85] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p50_ms | 40.33 [40.32, 40.33] | 40.33 [40.33, 40.34] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p95_ms | 40.36 [40.36, 40.37] | 40.38 [40.37, 40.38] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p99_ms | 40.68 [40.61, 40.75] | 40.99 [40.85, 41.14] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_bytes | 19973011.00 [19953235.00, 19977267.00] | 19870555.00 [19869308.00, 19985034.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_packets | 15611.00 [15592.00, 15616.00] | 15455.00 [15454.00, 15541.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tunnel_cpu_pct | 5.35 [5.15, 5.42] | 6.65 [6.46, 6.69] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 110683.02 [103401.24, 120877.51] | 94663.11 [93206.76, 101944.89] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 159.96 [159.35, 160.01] | 161.10 [160.31, 164.29] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.48 [148.35, 148.52] | 147.76 [147.66, 148.21] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 154.97 [154.92, 155.26] | 154.92 [154.84, 154.98] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 156.90 [156.90, 157.42] | 157.17 [157.16, 157.28] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.67 [11.83, 13.83] | 10.83 [10.67, 11.67] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 117964.80 [104857.60, 120877.51] | 93206.76 [87381.33, 94663.11] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 239.41 [239.15, 240.24] | 240.10 [237.62, 246.45] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 222.00 [221.77, 222.49] | 222.00 [221.86, 222.54] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.11 [232.11, 232.38] | 231.72 [231.44, 232.62] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.21 [235.21, 235.57] | 234.80 [234.75, 236.11] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.50 [12.00, 13.83] | 10.67 [10.00, 10.83] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 104857.60 [103765.33, 111411.20] | 95027.20 [91750.40, 95027.20] | below_baseline_range / improvement_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 121.48 [120.95, 122.09] | 131.28 [131.13, 131.91] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.31 [120.31, 120.32] | 120.32 [120.31, 120.32] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.35 [120.34, 120.36] | 120.36 [120.34, 120.37] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.61 [120.44, 120.67] | 120.87 [120.61, 120.88] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.00 [11.87, 12.75] | 10.87 [10.50, 10.87] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 122333.87 [110318.93, 123426.13] | 96119.47 [92842.67, 99396.27] | below_baseline_range / improvement_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 136.41 [135.62, 256.53] | 275.88 [267.63, 276.21] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.32 [120.31, 120.32] | 120.32 [120.32, 120.32] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 126.45 [126.12, 127.50] | 127.48 [127.48, 128.54] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 132.81 [131.86, 133.43] | 134.46 [133.56, 134.47] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 14.00 [12.62, 14.12] | 11.00 [10.62, 11.37] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 131072.00 [126702.93, 132164.27] | 99396.27 [98304.00, 112503.47] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 264.73 [137.08, 519.55] | 275.82 [140.79, 281.08] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.65 [120.61, 120.67] | 122.30 [121.44, 122.44] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 133.14 [132.50, 134.59] | 133.70 [133.65, 134.66] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 143.40 [134.69, 160.08] | 136.84 [136.81, 146.54] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 15.00 [14.50, 15.12] | 11.37 [11.25, 12.87] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 140902.40 [138717.87, 146363.73] | 108134.40 [107042.13, 109226.67] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 528.33 [266.90, 554.08] | 274.65 [143.15, 376.06] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.69 [124.48, 126.80] | 125.21 [124.54, 125.82] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 143.65 [134.62, 177.46] | 135.11 [133.90, 138.28] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 177.35 [154.33, 267.63] | 151.11 [135.86, 154.80] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.12 [15.87, 16.75] | 12.37 [12.25, 12.50] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 152141.84 [144812.76, 159470.93] | 103765.33 [103765.33, 105949.87] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.56 [0.00, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [0.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 539.23 [519.66, 558.80] | 286.17 [149.74, 504.27] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 127.90 [127.68, 128.11] | 129.30 [127.94, 130.45] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 148.14 [136.25, 160.04] | 139.57 [136.12, 139.76] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 207.32 [161.07, 253.56] | 145.03 [141.48, 147.13] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.50 [0.00, 18.25] | 11.87 [11.87, 12.12] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 150958.84 [144655.29, 157315.00] | 132251.11 [130610.09, 141476.05] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.39 [4.39, 4.40] | below_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.91 [0.91, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3739.00 [3737.00, 3741.00] | 3740.00 [3739.00, 3740.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 121.84 [121.41, 122.68] | 131.07 [128.62, 135.69] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 151.59 [147.58, 153.58] | 149.53 [131.53, 161.55] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.33 [40.33, 40.33] | 40.32 [40.32, 40.32] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.39 [40.36, 40.44] | 40.37 [40.36, 40.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 43.65 [41.62, 45.63] | 45.31 [44.68, 53.59] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 7.92 [7.58, 8.25] | 6.92 [6.83, 7.42] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 155527.98 [149179.90, 155754.29] | 152881.50 [140192.48, 156066.53] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.78 [3.77, 3.78] | 3.76 [3.76, 3.76] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.78] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3739.00 [3737.00, 3740.00] | 3737.00 [3736.00, 3739.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 121.95 [121.29, 122.06] | 136.59 [124.74, 138.63] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 163.57 [149.60, 163.58] | 145.69 [140.79, 154.10] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.32 [40.32, 40.33] | 40.32 [40.32, 40.34] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.37 [40.36, 40.44] | 40.37 [40.36, 40.40] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 53.65 [41.65, 53.66] | 46.87 [45.20, 47.73] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 7.00 [6.71, 7.00] | 6.86 [6.29, 7.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 117964.80 [113595.73, 126702.93] | 101944.89 [101944.89, 110683.02] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.09 [50.02, 50.45] | 57.67 [54.84, 59.93] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.65 [44.64, 44.72] | 44.53 [44.43, 44.58] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 47.92 [47.90, 48.04] | 48.03 [47.96, 48.10] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.04 [48.96, 49.08] | 49.24 [49.11, 49.33] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.50 [13.00, 14.50] | 11.67 [11.67, 12.67] | below_baseline_range / improvement_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 110683.02 [101944.89, 112139.38] | 93206.76 [90294.04, 103401.24] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 101.16 [101.06, 101.28] | 111.27 [111.11, 111.57] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.32 [100.31, 100.32] | 100.31 [100.31, 100.33] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.37 [100.35, 100.41] | 100.34 [100.34, 100.36] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.52 [100.51, 100.77] | 100.67 [100.47, 100.91] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.67 [11.67, 12.83] | 10.67 [10.33, 11.83] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 106313.96 [101944.89, 117964.80] | 96119.47 [94663.11, 97575.82] | below_baseline_range / improvement_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 21.72 [21.46, 22.17] | 31.70 [31.12, 31.86] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.32 [20.31, 20.33] | 20.31 [20.31, 20.32] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.34 [20.34, 20.37] | 20.35 [20.35, 20.36] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.57 [20.48, 20.87] | 20.95 [20.45, 21.31] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.17 [11.67, 13.50] | 11.00 [10.83, 11.17] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 112139.38 [109226.67, 115052.09] | 96119.47 [91750.40, 103401.24] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.12 [200.95, 202.75] | 211.42 [211.19, 211.54] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.32 [200.32, 200.32] | 200.32 [200.32, 200.32] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.35 [200.34, 200.38] | 200.39 [200.35, 200.51] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.60 [200.44, 200.62] | 200.91 [200.61, 200.95] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.83 [12.50, 13.17] | 11.00 [10.50, 11.83] | below_baseline_range / improvement_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 36909.78 [36545.41, 37210.21] | 36165.31 [34800.06, 37831.64] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 540.57 [540.48, 543.70] | 525.36 [504.72, 546.89] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 10.86 [9.98, 11.93] | 15.41 [14.30, 20.92] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 4.08 [4.05, 4.09] | 4.18 [3.98, 4.37] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 6.34 [6.28, 6.38] | 7.00 [6.78, 7.34] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 7.44 [7.44, 7.66] | 8.61 [8.49, 9.04] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 237.85 [236.87, 239.75] | 226.87 [226.50, 227.62] | below_baseline_range / improvement_signal |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 29166.85 [27529.97, 30772.72] | 33876.94 [32330.02, 34038.90] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 669.40 [611.96, 698.90] | 574.47 [565.54, 595.80] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 9.42 [8.52, 10.60] | 9.44 [9.40, 11.91] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 3.14 [2.98, 3.39] | 3.83 [3.69, 3.90] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 4.93 [4.71, 5.67] | 5.91 [5.77, 6.04] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 5.85 [5.76, 6.94] | 6.96 [6.64, 7.12] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 229.37 [224.49, 232.75] | 229.62 [229.48, 232.00] | overlapping_ranges / within_variance |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
