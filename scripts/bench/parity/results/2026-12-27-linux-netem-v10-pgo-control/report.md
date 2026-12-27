# Tsubasa parity benchmark report

Generated: 2026-12-27T07:10:30Z

- Suite: `netem`; rounds requested: 3; scenario count: 23
- Host: Linux 7.0.0-1024-azure x86_64 / x86_64; kernel: 7.0.0-1024-azure; CPU count: 4
- CPU model: Intel(R) Xeon(R) 6973P-C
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
| carrier-faketcp-adaptive | adaptive | our-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.54 [40.53, 40.54] | 40.60 [40.60, 40.60] | 40.69 [40.67, 40.70] |
| carrier-faketcp-adaptive | adaptive | upstream-tun | 3 | 3.84 [3.84, 3.84] | 100.00 [100.00, 100.00] | 40.40 [40.39, 40.40] | 40.44 [40.44, 40.44] | 40.51 [40.50, 40.52] |
| carrier-udp-block-auto | adaptive | our-tun | 3 | 0.89 [0.89, 0.89] | 23.06 [23.05, 23.07] | 40.44 [40.43, 40.44] | 40.49 [40.48, 40.50] | 40.63 [40.59, 40.71] |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.69] | 96.08 [96.07, 96.12] | 40.40 [40.40, 40.40] | 40.44 [40.43, 40.44] | 40.49 [40.47, 40.50] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.20 [148.09, 148.35] | 155.28 [154.93, 155.40] | 157.34 [157.01, 157.55] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.24 [148.11, 148.50] | 154.94 [154.81, 155.20] | 156.99 [156.95, 157.40] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.41 [222.11, 222.69] | 232.36 [232.04, 232.60] | 235.61 [235.24, 235.64] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.83 [222.43, 223.12] | 232.17 [232.07, 232.82] | 235.19 [235.03, 235.75] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.42 [120.42, 120.42] | 120.46 [120.46, 120.47] | 137.64 [137.35, 138.87] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.39 [120.39, 120.39] | 120.43 [120.42, 120.43] | 120.47 [120.46, 120.47] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.43 [120.43, 120.43] | 129.85 [128.99, 130.98] | 139.65 [139.59, 155.19] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.40 [120.40, 120.40] | 128.54 [127.46, 128.65] | 146.33 [132.14, 147.97] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.07 [121.66, 122.59] | 136.18 [134.62, 136.73] | 157.42 [150.22, 162.88] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 121.54 [120.70, 121.79] | 134.63 [132.90, 156.38] | 161.05 [142.47, 179.11] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.59 [9.59, 9.60] | 99.94 [99.94, 100.00] | 126.50 [125.42, 126.71] | 138.54 [135.64, 138.64] | 159.42 [158.33, 161.51] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.63 [123.86, 124.79] | 135.40 [134.65, 138.47] | 159.63 [154.13, 166.67] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.59, 9.60] | 100.00 [99.89, 100.00] | 130.72 [129.64, 130.85] | 143.28 [139.46, 143.95] | 156.98 [147.29, 169.66] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.54 [7.54, 9.60] | 99.40 [78.54, 100.00] | 129.60 [128.01, 132.28] | 196.08 [154.40, 292.68] | 388.77 [255.83, 538.10] |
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
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.40 [4.39, 4.40] | 91.57 [91.53, 91.62] | 40.43 [40.42, 40.43] | 40.47 [40.47, 40.48] | 53.50 [49.11, 56.53] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.39, 4.40] | 91.63 [91.40, 91.65] | 40.40 [40.39, 40.40] | 40.44 [40.43, 40.45] | 41.65 [40.63, 46.31] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.77 [3.77, 3.77] | 78.51 [78.44, 78.56] | 40.43 [40.42, 40.43] | 40.47 [40.47, 40.48] | 54.61 [48.84, 54.95] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.77 [3.77, 3.78] | 78.64 [78.64, 78.66] | 40.39 [40.39, 40.39] | 40.44 [40.44, 40.45] | 65.64 [65.53, 67.67] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.63 [44.58, 44.66] | 47.95 [47.93, 48.04] | 49.08 [49.04, 49.08] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.66 [44.64, 44.87] | 48.02 [47.94, 48.05] | 49.10 [49.10, 49.10] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.42 [100.42, 100.43] | 100.46 [100.46, 100.47] | 100.49 [100.49, 100.50] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.39 [100.39, 100.40] | 100.43 [100.42, 100.44] | 100.47 [100.46, 100.50] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.42 [20.42, 20.43] | 20.46 [20.46, 20.47] | 20.49 [20.48, 20.50] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.39 [20.39, 20.39] | 20.43 [20.43, 20.43] | 20.47 [20.47, 20.48] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.42 [200.42, 200.42] | 200.46 [200.46, 200.46] | 200.49 [200.49, 200.49] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.39 [200.39, 200.40] | 200.43 [200.42, 200.44] | 200.48 [200.48, 200.49] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 563.41 [536.00, 566.11] | 100.00 [100.00, 100.00] | 3.28 [3.27, 3.44] | 7.47 [7.28, 7.67] | 23.02 [22.44, 23.57] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 758.04 [735.56, 770.67] | 100.00 [100.00, 100.00] | 2.79 [2.75, 2.88] | 4.54 [4.39, 4.58] | 5.44 [5.24, 5.52] |
| throughput-clean-base | base | our-tun | 3 | 761.37 [759.84, 779.60] | 100.00 [100.00, 100.00] | 2.86 [2.77, 2.87] | 4.56 [4.38, 4.57] | 5.38 [5.20, 5.44] |
| throughput-clean-base | base | upstream-tun | 3 | 922.47 [869.73, 924.07] | 100.00 [100.00, 100.00] | 2.16 [2.15, 2.27] | 3.49 [3.48, 3.81] | 4.24 [4.12, 4.72] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 2.000 [1.870, 2.020] | 25.0 [23.4, 25.2] | 546133.3 [510634.7, 551594.7] | — | — |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.430 [0.430, 0.450] | 5.4 [5.4, 5.6] | 117418.7 [117418.7, 122880.0] | — | — |
| carrier-udp-block-auto | our-tun | 3 | 1.300 [1.210, 1.370] | 5.0 [4.7, 5.3] | 473907.9 [440915.0, 499009.7] | — | — |
| carrier-udp-block-auto | upstream-tun | 3 | 1.350 [1.320, 1.400] | 5.2 [5.1, 5.4] | 118000.2 [115447.3, 122431.8] | 1081.3 [1068.5, 1085.0] | — |
| jitter-20-adaptive | our-tun | 3 | 0.780 [0.760, 0.790] | 13.0 [12.7, 13.2] | 113595.7 [110683.0, 115052.1] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 0.740 [0.710, 0.750] | 12.3 [11.8, 12.5] | 107770.3 [103401.2, 109226.7] | — | — |
| jitter-40-adaptive | our-tun | 3 | 0.750 [0.740, 0.800] | 12.5 [12.3, 13.3] | 109226.7 [107770.3, 116508.4] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 0.730 [0.710, 0.730] | 12.2 [11.8, 12.2] | 106314.0 [103401.2, 106314.0] | — | — |
| loss-00-adaptive | our-tun | 3 | 1.080 [1.080, 1.090] | 13.5 [13.5, 13.6] | 117964.8 [117964.8, 119057.1] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 0.940 [0.940, 0.950] | 11.7 [11.7, 11.9] | 102673.1 [102673.1, 103765.3] | — | — |
| loss-01-adaptive | our-tun | 3 | 1.170 [1.070, 1.170] | 14.6 [13.4, 14.6] | 127795.2 [116872.5, 127795.2] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.050 [1.040, 1.050] | 13.1 [13.0, 13.1] | 114688.0 [113595.7, 114688.0] | — | — |
| loss-05-adaptive | our-tun | 3 | 1.030 [1.020, 1.040] | 12.9 [12.7, 13.0] | 112503.5 [111411.2, 113595.7] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.110 [1.090, 1.170] | 13.9 [13.6, 14.6] | 121241.6 [119057.1, 127795.2] | — | — |
| loss-10-adaptive | our-tun | 3 | 1.060 [1.050, 1.100] | 13.2 [13.1, 13.7] | 115780.3 [114759.7, 120224.5] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.170 [1.130, 1.240] | 14.6 [14.1, 15.5] | 127795.2 [123426.1, 135441.1] | — | — |
| loss-20-adaptive | our-tun | 3 | 1.030 [0.990, 1.050] | 12.9 [12.4, 13.1] | 112630.2 [108134.4, 114688.0] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.280 [1.060, 1.280] | 16.0 [13.2, 16.0] | 140654.1 [139810.1, 147420.4] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.980 [0.950, 1.020] | 8.2 [7.9, 8.5] | 155782.6 [151151.3, 162229.6] | 131.5 [126.3, 135.0] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.860 [0.840, 0.870] | 7.2 [7.0, 7.2] | 136657.5 [133503.7, 138624.7] | 122.2 [121.8, 123.8] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.060 [1.060, 1.080] | 7.6 [7.6, 7.7] | 168530.2 [168438.3, 171866.4] | 135.2 [127.5, 139.2] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.870 [0.870, 0.940] | 6.2 [6.2, 6.7] | 138095.8 [138095.8, 149179.9] | 122.1 [122.0, 122.3] | — |
| reorder-25-adaptive | our-tun | 3 | 0.820 [0.810, 0.850] | 13.7 [13.5, 14.2] | 119421.2 [117964.8, 123790.2] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 0.800 [0.790, 0.850] | 13.3 [13.2, 14.2] | 116508.4 [115052.1, 123790.2] | — | — |
| rtt-100-adaptive | our-tun | 3 | 0.780 [0.750, 0.810] | 13.0 [12.5, 13.5] | 113595.7 [109226.7, 117964.8] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 0.740 [0.710, 0.790] | 12.3 [11.8, 13.2] | 107770.3 [103401.2, 115052.1] | — | — |
| rtt-20-adaptive | our-tun | 3 | 0.760 [0.740, 0.770] | 12.7 [12.3, 12.8] | 110683.0 [107770.3, 112139.4] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 0.710 [0.700, 0.730] | 11.8 [11.7, 12.2] | 103401.2 [101944.9, 106314.0] | — | — |
| rtt-200-adaptive | our-tun | 3 | 0.760 [0.760, 0.770] | 12.7 [12.7, 12.8] | 110683.0 [110683.0, 112139.4] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 0.740 [0.720, 0.740] | 12.3 [12.0, 12.3] | 107770.3 [104857.6, 107770.3] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 17.130 [17.000, 17.160] | 214.1 [212.5, 214.5] | 31729.0 [31638.7, 33570.3] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.460 [18.100, 18.530] | 230.7 [226.2, 231.6] | 25534.8 [25211.8, 25802.1] | — | — |
| throughput-clean-base | our-tun | 3 | 18.440 [18.420, 18.560] | 230.5 [230.2, 232.0] | 25418.0 [24801.7, 25559.7] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.000 [17.670, 18.220] | 225.0 [220.9, 227.7] | 20674.9 [20460.3, 21302.8] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-faketcp-adaptive | our-tun | 3 | 2.710 [1.180, 3.550] | 33.9 [14.7, 44.4] | 740010.7 [322218.7, 969386.7] |
| carrier-faketcp-adaptive | upstream-tun | 3 | 0.420 [0.360, 0.420] | 5.2 [4.5, 5.2] | 114688.0 [98304.0, 114688.0] |
| carrier-udp-block-auto | our-tun | 3 | 2.510 [2.340, 7.710] | 9.7 [9.0, 29.7] | 915006.9 [852323.1, 2809466.6] |
| carrier-udp-block-auto | upstream-tun | 3 | 1.320 [0.730, 6.160] | 5.1 [2.8, 23.7] | 115447.3 [63807.5, 538700.0] |
| jitter-20-adaptive | our-tun | 3 | 1.380 [1.290, 3.850] | 23.0 [21.5, 64.2] | 200977.1 [187869.9, 560696.9] |
| jitter-20-adaptive | upstream-tun | 3 | 1.080 [1.080, 1.720] | 18.0 [18.0, 28.7] | 157286.4 [157286.4, 250493.2] |
| jitter-40-adaptive | our-tun | 3 | 1.210 [1.170, 1.280] | 20.2 [19.5, 21.3] | 176219.0 [170393.6, 186413.5] |
| jitter-40-adaptive | upstream-tun | 3 | 1.030 [0.990, 1.300] | 17.2 [16.5, 21.7] | 150004.6 [144179.2, 189326.2] |
| loss-00-adaptive | our-tun | 3 | 0.700 [0.550, 2.230] | 8.7 [6.9, 27.9] | 76458.7 [60074.7, 243575.5] |
| loss-00-adaptive | upstream-tun | 3 | 0.700 [0.380, 1.420] | 8.7 [4.7, 17.7] | 76458.7 [41506.1, 155101.9] |
| loss-01-adaptive | our-tun | 3 | 6.480 [3.940, 6.630] | 81.0 [49.2, 82.9] | 707788.8 [430353.1, 724172.8] |
| loss-01-adaptive | upstream-tun | 3 | 0.710 [0.410, 1.300] | 8.9 [5.1, 16.2] | 77550.9 [44782.9, 141994.7] |
| loss-05-adaptive | our-tun | 3 | 0.870 [0.740, 1.740] | 10.9 [9.2, 21.7] | 95027.2 [80827.7, 190054.4] |
| loss-05-adaptive | upstream-tun | 3 | 2.490 [0.500, 2.600] | 31.1 [6.2, 32.5] | 271974.4 [54613.3, 283989.3] |
| loss-10-adaptive | our-tun | 3 | 3.890 [1.300, 9.040] | 48.6 [16.2, 113.0] | 425157.5 [142083.5, 987409.1] |
| loss-10-adaptive | upstream-tun | 3 | 2.670 [1.470, 6.370] | 33.4 [18.4, 79.6] | 291635.2 [160563.2, 695773.9] |
| loss-20-adaptive | our-tun | 3 | 1.660 [1.320, 1.890] | 20.7 [16.5, 23.6] | 181316.3 [144179.2, 206670.9] |
| loss-20-adaptive | upstream-tun | 3 | 1.660 [0.930, 1.760] | 20.7 [11.6, 22.0] | 182410.7 [101580.8, 244773.4] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.830 [0.660, 2.010] | 6.9 [5.5, 16.7] | 132010.4 [104914.8, 319804.2] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.730 [0.740, 5.330] | 14.4 [6.2, 44.4] | 275655.9 [117610.4, 846958.6] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 0.830 [0.810, 3.290] | 5.9 [5.8, 23.5] | 132082.5 [128712.3, 523079.7] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.950 [0.340, 1.200] | 6.8 [2.4, 8.6] | 150794.3 [53968.5, 190442.4] |
| reorder-25-adaptive | our-tun | 3 | 1.300 [1.270, 1.300] | 21.7 [21.2, 21.7] | 189326.2 [184957.2, 189326.2] |
| reorder-25-adaptive | upstream-tun | 3 | 1.170 [1.020, 1.440] | 19.5 [17.0, 24.0] | 170393.6 [148548.3, 209715.2] |
| rtt-100-adaptive | our-tun | 3 | 0.450 [0.410, 1.760] | 7.5 [6.8, 29.3] | 65536.0 [59710.6, 256318.6] |
| rtt-100-adaptive | upstream-tun | 3 | 0.350 [0.220, 5.490] | 5.8 [3.7, 91.5] | 50972.4 [32039.8, 799539.2] |
| rtt-20-adaptive | our-tun | 3 | 0.870 [0.350, 2.570] | 14.5 [5.8, 42.8] | 126702.9 [50972.4, 374283.4] |
| rtt-20-adaptive | upstream-tun | 3 | 0.260 [0.130, 0.280] | 4.3 [2.2, 4.7] | 37865.2 [18932.6, 40778.0] |
| rtt-200-adaptive | our-tun | 3 | 0.410 [0.330, 0.820] | 6.8 [5.5, 13.7] | 59710.6 [48059.7, 119421.2] |
| rtt-200-adaptive | upstream-tun | 3 | 0.580 [0.170, 0.720] | 9.7 [2.8, 12.0] | 84468.6 [24758.0, 104857.6] |
| throughput-clean-adaptive | our-tun | 3 | 22.530 [22.500, 22.720] | 281.6 [281.2, 284.0] | 42284.2 [41731.1, 44017.0] |
| throughput-clean-adaptive | upstream-tun | 3 | 24.720 [24.520, 24.720] | 309.0 [306.5, 309.0] | 34193.9 [33633.9, 34954.0] |
| throughput-clean-base | our-tun | 3 | 25.370 [25.230, 25.550] | 317.1 [315.4, 319.4] | 34745.2 [34364.6, 35008.4] |
| throughput-clean-base | upstream-tun | 3 | 25.550 [25.370, 25.610] | 319.4 [317.1, 320.1] | 29060.6 [28837.7, 30802.9] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| carrier-faketcp-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 117418.67 [117418.67, 122880.00] | 546133.33 [510634.67, 551594.67] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.84 [3.84, 3.84] | 3.84 [3.84, 3.84] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_max_ms | 40.80 [40.70, 40.81] | 55.50 [54.89, 55.90] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.40 [40.39, 40.40] | 40.54 [40.53, 40.54] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.44 [40.44, 40.44] | 40.60 [40.60, 40.60] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 40.51 [40.50, 40.52] | 40.69 [40.67, 40.70] | above_baseline_range / regression_signal |
| carrier-faketcp-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 5.37 [5.37, 5.62] | 25.00 [23.37, 25.25] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 118000.20 [115447.26, 122431.81] | 473907.94 [440914.98, 499009.70] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivered_mbps | 3.69 [3.69, 3.69] | 0.89 [0.89, 0.89] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | delivery_ratio | 0.96 [0.96, 0.96] | 0.23 [0.23, 0.23] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| carrier-udp-block-auto | our-tun vs upstream-tun | echoes_after_fault | 7594.00 [7594.00, 7598.00] | 0.00 [0.00, 0.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_max_ms | 80.46 [80.43, 80.51] | 54.92 [54.22, 55.49] | below_baseline_range / improvement_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p50_ms | 40.40 [40.40, 40.40] | 40.44 [40.43, 40.44] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p95_ms | 40.44 [40.43, 40.44] | 40.49 [40.48, 40.50] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | rtt_p99_ms | 40.49 [40.47, 40.50] | 40.63 [40.59, 40.71] | above_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_bytes | 19967893.00 [19966352.00, 19976598.00] | 1650.00 [1430.00, 1650.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tcp_forwarded_packets | 15605.00 [15604.00, 15610.00] | 22.00 [22.00, 22.00] | below_baseline_range / regression_signal |
| carrier-udp-block-auto | our-tun vs upstream-tun | tunnel_cpu_pct | 5.19 [5.08, 5.38] | 5.00 [4.65, 5.27] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 107770.31 [103401.24, 109226.67] | 113595.73 [110683.02, 115052.09] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 160.07 [159.66, 160.13] | 159.93 [159.90, 160.01] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.24 [148.11, 148.50] | 148.20 [148.09, 148.35] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 154.94 [154.81, 155.20] | 155.28 [154.93, 155.40] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 156.99 [156.95, 157.40] | 157.34 [157.01, 157.55] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.33 [11.83, 12.50] | 13.00 [12.67, 13.17] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 106313.96 [103401.24, 106313.96] | 109226.67 [107770.31, 116508.44] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 239.33 [238.41, 239.45] | 240.30 [239.51, 240.31] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 222.83 [222.43, 223.12] | 222.41 [222.11, 222.69] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.17 [232.07, 232.82] | 232.36 [232.04, 232.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.19 [235.03, 235.75] | 235.61 [235.24, 235.64] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.17 [11.83, 12.17] | 12.50 [12.33, 13.33] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 102673.07 [102673.07, 103765.33] | 117964.80 [117964.80, 119057.07] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 121.42 [121.14, 122.78] | 163.11 [162.23, 163.12] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.39 [120.39, 120.39] | 120.42 [120.42, 120.42] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.43 [120.42, 120.43] | 120.46 [120.46, 120.47] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.47 [120.46, 120.47] | 137.64 [137.35, 138.87] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.75 [11.75, 11.87] | 13.50 [13.50, 13.62] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 114688.00 [113595.73, 114688.00] | 127795.20 [116872.53, 127795.20] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 284.11 [135.79, 521.62] | 164.29 [162.33, 277.69] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.40 [120.40, 120.40] | 120.43 [120.43, 120.43] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 128.54 [127.46, 128.65] | 129.85 [128.99, 130.98] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 146.33 [132.14, 147.97] | 139.65 [139.59, 155.19] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.12 [13.00, 13.12] | 14.62 [13.37, 14.62] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 121241.60 [119057.07, 127795.20] | 112503.47 [111411.20, 113595.73] | below_baseline_range / improvement_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 520.36 [259.70, 524.49] | 281.09 [176.99, 284.90] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 121.54 [120.70, 121.79] | 122.07 [121.66, 122.59] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 134.63 [132.90, 156.38] | 136.18 [134.62, 136.73] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 161.05 [142.47, 179.11] | 157.42 [150.22, 162.88] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.87 [13.62, 14.62] | 12.87 [12.75, 13.00] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 127795.20 [123426.13, 135441.07] | 115780.27 [114759.72, 120224.47] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.59 [9.59, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 517.05 [290.37, 520.69] | 282.09 [274.67, 282.41] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.63 [123.86, 124.79] | 126.50 [125.42, 126.71] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 135.40 [134.65, 138.47] | 138.54 [135.64, 138.64] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 159.63 [154.13, 166.67] | 159.42 [158.33, 161.51] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 14.62 [14.12, 15.50] | 13.25 [13.12, 13.75] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 140654.06 [139810.13, 147420.36] | 112630.18 [108134.40, 114688.00] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.54 [7.54, 9.60] | 9.60 [9.59, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.99 [0.79, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 664.75 [295.73, 921.10] | 280.67 [177.35, 507.64] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 129.60 [128.01, 132.28] | 130.72 [129.64, 130.85] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 196.08 [154.40, 292.68] | 143.28 [139.46, 143.95] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 388.77 [255.83, 538.10] | 156.98 [147.29, 169.66] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.00 [13.25, 16.00] | 12.87 [12.37, 13.12] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 136657.48 [133503.67, 138624.65] | 155782.62 [151151.25, 162229.63] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.39, 4.40] | 4.40 [4.39, 4.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.91, 0.92] | 0.92 [0.92, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3740.00 [3738.00, 3741.00] | 3740.00 [3738.00, 3742.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.18 [121.81, 123.76] | 131.51 [126.27, 134.96] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 154.26 [121.48, 155.51] | 152.09 [150.04, 161.68] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.40 [40.39, 40.40] | 40.43 [40.42, 40.43] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.44 [40.43, 40.45] | 40.47 [40.47, 40.48] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 41.65 [40.63, 46.31] | 53.50 [49.11, 56.53] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 7.17 [7.00, 7.25] | 8.17 [7.92, 8.50] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 138095.84 [138095.84, 149179.90] | 168530.23 [168438.29, 171866.40] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.78] | 3.77 [3.77, 3.77] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.79 [0.78, 0.79] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3742.00 [3740.00, 3743.00] | 3739.00 [3738.00, 3739.00] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.10 [121.99, 122.32] | 135.19 [127.51, 139.15] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 159.60 [157.63, 163.62] | 161.00 [152.27, 161.35] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.39 [40.39, 40.39] | 40.43 [40.42, 40.43] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.44 [40.44, 40.45] | 40.47 [40.47, 40.48] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 65.64 [65.53, 67.67] | 54.61 [48.84, 54.95] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 6.21 [6.21, 6.71] | 7.57 [7.57, 7.71] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 116508.44 [115052.09, 123790.22] | 119421.16 [117964.80, 123790.22] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.28 [50.14, 50.43] | 50.30 [50.24, 50.37] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.66 [44.64, 44.87] | 44.63 [44.58, 44.66] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 48.02 [47.94, 48.05] | 47.95 [47.93, 48.04] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.10 [49.10, 49.10] | 49.08 [49.04, 49.08] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.33 [13.17, 14.17] | 13.67 [13.50, 14.17] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 107770.31 [103401.24, 115052.09] | 113595.73 [109226.67, 117964.80] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 100.85 [100.84, 101.28] | 101.78 [100.67, 102.76] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.39 [100.39, 100.40] | 100.42 [100.42, 100.43] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.43 [100.42, 100.44] | 100.46 [100.46, 100.47] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.47 [100.46, 100.50] | 100.49 [100.49, 100.50] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.33 [11.83, 13.17] | 13.00 [12.50, 13.50] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 103401.24 [101944.89, 106313.96] | 110683.02 [107770.31, 112139.38] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 20.95 [20.85, 21.36] | 21.07 [20.72, 21.97] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.39 [20.39, 20.39] | 20.42 [20.42, 20.43] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.43 [20.43, 20.43] | 20.46 [20.46, 20.47] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.47 [20.47, 20.48] | 20.49 [20.48, 20.50] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.83 [11.67, 12.17] | 12.67 [12.33, 12.83] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 107770.31 [104857.60, 107770.31] | 110683.02 [110683.02, 112139.38] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.21 [201.12, 202.57] | 200.63 [200.62, 201.01] | below_baseline_range / improvement_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.39 [200.39, 200.40] | 200.42 [200.42, 200.42] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.43 [200.42, 200.44] | 200.46 [200.46, 200.46] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.48 [200.48, 200.49] | 200.49 [200.49, 200.49] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.33 [12.00, 12.33] | 12.67 [12.67, 12.83] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 25534.77 [25211.82, 25802.11] | 31728.96 [31638.73, 33570.28] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 758.04 [735.56, 770.67] | 563.41 [536.00, 566.11] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 8.50 [6.63, 9.05] | 40.85 [39.28, 43.30] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 2.79 [2.75, 2.88] | 3.28 [3.27, 3.44] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 4.54 [4.39, 4.58] | 7.47 [7.28, 7.67] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 5.44 [5.24, 5.52] | 23.02 [22.44, 23.57] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 230.75 [226.25, 231.62] | 214.12 [212.50, 214.50] | below_baseline_range / improvement_signal |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 20674.91 [20460.31, 21302.85] | 25418.00 [24801.70, 25559.68] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 922.47 [869.73, 924.07] | 761.37 [759.84, 779.60] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 6.49 [5.53, 9.64] | 8.67 [7.33, 9.61] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 2.16 [2.15, 2.27] | 2.86 [2.77, 2.87] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 3.49 [3.48, 3.81] | 4.56 [4.38, 4.57] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 4.24 [4.12, 4.72] | 5.38 [5.20, 5.44] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 225.00 [220.87, 227.75] | 230.50 [230.24, 231.99] | above_baseline_range / regression_signal |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
