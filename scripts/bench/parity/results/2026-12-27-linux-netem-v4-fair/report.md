# Tsubasa parity benchmark report

Generated: 2026-12-26T23:45:50Z

- Suite: `netem`; rounds requested: 3; scenario count: 18
- Host: Linux 7.0.0-1024-azure x86_64 / x86_64; kernel: 7.0.0-1024-azure; CPU count: 4
- CPU model: AMD EPYC 7763 64-Core Processor
- Hostname: runnervmee2he
- netem available: True; running as root: True
- Adapters: `upstream-tun` (tun, carriers: udp,fake-tcp,auto), `our-tun` (tun, carriers: udp)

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
| proxy-tcp-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit |
| proxy-udp-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit |

Run results: ok=93, skipped=15

Skipped/failed cases:
- `carrier-udp-block-auto` × `our-tun` round 1: skipped — adapter our-tun does not support carrier 'auto' (declared carriers: udp)
- `proxy-tcp-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `carrier-udp-block-auto` × `our-tun` round 2: skipped — adapter our-tun does not support carrier 'auto' (declared carriers: udp)
- `proxy-tcp-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `carrier-udp-block-auto` × `our-tun` round 3: skipped — adapter our-tun does not support carrier 'auto' (declared carriers: udp)
- `proxy-tcp-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-adaptive` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)

## Delivery, throughput and latency

Cells: median [min, max] across completed rounds. Delivered Mbps counts unique measurement payload bytes echoed. RTT is the application round trip through the tunnel.

| Scenario | Setting | Adapter | n | Delivered Mbps | Delivery % | RTT p50 ms | RTT p95 ms | RTT p99 ms |
|---|---|---|---:|---:|---:|---:|---:|---:|
| carrier-udp-block-auto | adaptive | our-tun | 0 | — | — | — | — | — |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.69] | 96.07 [96.02, 96.09] | 40.45 [40.45, 40.46] | 40.50 [40.49, 40.51] | 40.56 [40.54, 40.57] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.23 [148.19, 148.28] | 155.23 [155.10, 155.31] | 157.56 [157.36, 157.67] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.23 [148.14, 148.56] | 155.03 [154.78, 155.24] | 157.20 [156.97, 157.60] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.19 [221.84, 222.70] | 232.52 [232.22, 232.59] | 235.90 [235.32, 236.16] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.71 [222.65, 222.79] | 232.44 [232.29, 232.55] | 235.51 [235.38, 235.63] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.45 [120.45, 120.46] | 120.56 [120.54, 120.57] | 120.72 [120.68, 120.88] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.42 [120.42, 120.43] | 120.46 [120.45, 120.46] | 120.57 [120.53, 120.59] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.46 [120.46, 120.47] | 128.44 [127.77, 128.64] | 134.17 [133.98, 134.39] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.42 [120.42, 120.44] | 127.35 [126.65, 127.69] | 133.67 [133.60, 134.58] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 121.90 [121.58, 122.75] | 134.69 [133.35, 134.96] | 141.68 [138.35, 160.89] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [99.99, 100.00] | 120.83 [120.56, 122.03] | 138.20 [134.69, 156.95] | 162.08 [159.70, 187.57] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 126.47 [125.37, 126.75] | 137.05 [134.77, 139.47] | 140.38 [138.04, 152.19] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.40 [124.08, 124.61] | 135.37 [134.68, 135.60] | 160.09 [158.61, 164.92] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 128.80 [127.91, 128.99] | 137.33 [135.62, 137.75] | 141.09 [137.53, 146.99] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.55 [9.51, 9.58] | 99.46 [99.06, 99.80] | 129.36 [128.43, 129.66] | 168.64 [168.14, 176.24] | 290.60 [285.14, 292.59] |
| proxy-tcp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-tcp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-udp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-udp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.39 [4.39, 4.40] | 91.43 [91.42, 91.58] | 40.46 [40.46, 40.47] | 40.53 [40.53, 40.54] | 50.89 [50.87, 53.96] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.67 [91.63, 91.68] | 40.42 [40.42, 40.44] | 40.47 [40.46, 40.48] | 45.98 [41.79, 45.99] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.76 [3.76, 3.77] | 78.40 [78.36, 78.47] | 40.48 [40.47, 40.48] | 40.51 [40.51, 40.54] | 54.28 [53.38, 54.36] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.77 [3.77, 3.77] | 78.56 [78.54, 78.64] | 40.42 [40.42, 40.42] | 40.47 [40.47, 40.48] | 61.73 [49.86, 69.22] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.69 [44.64, 44.75] | 48.11 [48.08, 48.15] | 49.26 [49.17, 49.26] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.81 [44.80, 44.91] | 48.13 [48.01, 48.17] | 49.17 [49.14, 49.21] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.45 [100.45, 100.45] | 100.57 [100.53, 100.60] | 100.84 [100.67, 100.93] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.42 [100.41, 100.42] | 100.44 [100.44, 100.46] | 100.54 [100.52, 100.61] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.45 [20.45, 20.47] | 20.55 [20.53, 20.60] | 20.69 [20.63, 20.69] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.41 [20.41, 20.42] | 20.44 [20.44, 20.45] | 20.53 [20.53, 20.54] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.46 [200.45, 200.47] | 200.54 [200.54, 200.55] | 200.62 [200.61, 200.96] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.44 [200.42, 200.44] | 200.47 [200.46, 200.47] | 200.56 [200.54, 200.58] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 278.81 [277.21, 281.21] | 100.00 [100.00, 100.00] | 7.54 [7.51, 7.63] | 11.93 [11.91, 12.14] | 15.67 [15.33, 18.90] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 349.04 [346.00, 349.22] | 100.00 [99.99, 100.00] | 6.09 [5.71, 6.12] | 9.08 [8.68, 9.24] | 10.69 [10.19, 11.07] |
| throughput-clean-base | base | our-tun | 3 | 314.80 [310.05, 316.69] | 100.00 [100.00, 100.00] | 6.62 [6.57, 6.76] | 10.04 [9.72, 10.07] | 12.01 [11.21, 12.32] |
| throughput-clean-base | base | upstream-tun | 3 | 399.04 [394.59, 400.75] | 100.00 [100.00, 100.00] | 5.01 [4.96, 5.09] | 7.76 [7.72, 7.87] | 9.31 [9.18, 9.48] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-udp-block-auto | upstream-tun | 3 | 2.560 [2.520, 2.630] | 9.8 [9.7, 10.1] | 223852.9 [220399.3, 230135.1] | 1083.2 [1080.0, 1097.1] | — |
| jitter-20-adaptive | our-tun | 3 | 2.080 [2.010, 2.270] | 34.7 [33.5, 37.8] | 302922.0 [292727.5, 330592.7] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 1.290 [1.280, 1.300] | 21.5 [21.3, 21.7] | 187869.9 [186413.5, 189326.2] | — | — |
| jitter-40-adaptive | our-tun | 3 | 2.000 [1.910, 2.000] | 33.3 [31.8, 33.3] | 291271.1 [278163.9, 291271.1] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 1.320 [1.280, 1.320] | 22.0 [21.3, 22.0] | 192238.9 [186413.5, 192238.9] | — | — |
| loss-00-adaptive | our-tun | 3 | 2.520 [2.470, 2.640] | 31.5 [30.9, 33.0] | 275251.2 [269789.9, 288358.4] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 1.760 [1.700, 1.790] | 22.0 [21.2, 22.4] | 192238.9 [185685.3, 195515.7] | — | — |
| loss-01-adaptive | our-tun | 3 | 2.610 [2.580, 2.630] | 32.6 [32.2, 32.9] | 285081.6 [281804.8, 287266.1] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.860 [1.850, 1.920] | 23.2 [23.1, 24.0] | 203161.6 [202069.3, 209715.2] | — | — |
| loss-05-adaptive | our-tun | 3 | 2.600 [2.540, 2.610] | 32.5 [31.7, 32.6] | 283989.3 [277435.7, 285081.6] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.950 [1.910, 2.020] | 24.4 [23.9, 25.2] | 212992.0 [208649.0, 220637.9] | — | — |
| loss-10-adaptive | our-tun | 3 | 2.530 [2.460, 2.580] | 31.6 [30.7, 32.2] | 276343.5 [268697.6, 281804.8] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 2.100 [2.060, 2.140] | 26.2 [25.7, 26.7] | 229376.0 [225006.9, 233745.1] | — | — |
| loss-20-adaptive | our-tun | 3 | 2.530 [2.480, 2.580] | 31.6 [31.0, 32.2] | 276343.5 [270882.1, 281804.8] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 2.240 [2.200, 2.290] | 28.0 [27.5, 28.6] | 245989.9 [242572.8, 250630.3] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.900 [1.820, 1.910] | 15.8 [15.2, 15.9] | 302633.1 [289943.5, 303727.7] | 130.6 [130.4, 141.1] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.550 [1.510, 1.610] | 12.9 [12.6, 13.4] | 246256.5 [239988.7, 255742.5] | 123.1 [121.8, 123.3] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 1.910 [1.840, 2.110] | 13.6 [13.1, 15.1] | 304115.1 [292702.8, 336143.3] | 131.3 [129.7, 138.3] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 1.610 [1.610, 1.620] | 11.5 [11.5, 11.6] | 255882.0 [255556.7, 257424.5] | 122.1 [121.2, 122.3] | — |
| reorder-25-adaptive | our-tun | 3 | 2.150 [1.990, 2.320] | 35.8 [33.2, 38.7] | 313116.4 [289814.8, 337874.5] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 1.390 [1.390, 1.450] | 23.2 [23.2, 24.2] | 202433.4 [202433.4, 211171.6] | — | — |
| rtt-100-adaptive | our-tun | 3 | 2.060 [1.980, 2.140] | 34.3 [33.0, 35.7] | 300009.2 [288358.4, 311660.1] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 1.270 [1.240, 1.300] | 21.2 [20.7, 21.7] | 184957.2 [180588.1, 189326.2] | — | — |
| rtt-20-adaptive | our-tun | 3 | 1.890 [1.830, 2.120] | 31.5 [30.5, 35.3] | 275251.2 [266513.1, 308747.4] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 1.270 [1.250, 1.270] | 21.2 [20.8, 21.2] | 184957.2 [182044.4, 184957.2] | — | — |
| rtt-200-adaptive | our-tun | 3 | 2.070 [2.060, 2.160] | 34.5 [34.3, 36.0] | 301465.6 [300009.2, 314572.8] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 1.380 [1.350, 1.410] | 23.0 [22.5, 23.5] | 200977.1 [196608.0, 205346.1] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 19.550 [19.470, 19.870] | 244.4 [243.4, 248.4] | 73522.9 [72600.0, 75156.9] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.980 [18.750, 19.050] | 237.2 [234.4, 238.1] | 56987.6 [56822.2, 57223.1] | — | — |
| throughput-clean-base | our-tun | 3 | 19.240 [19.120, 19.300] | 240.5 [239.0, 241.2] | 63699.6 [63686.2, 65271.8] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.540 [18.520, 18.550] | 231.7 [231.5, 231.8] | 48664.5 [48510.0, 49287.5] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-udp-block-auto | upstream-tun | 3 | 6.740 [1.390, 7.570] | 25.9 [5.3, 29.1] | 589362.7 [121569.5, 662404.1] |
| jitter-20-adaptive | our-tun | 3 | 2.440 [2.220, 2.660] | 40.7 [37.0, 44.3] | 355350.8 [323310.9, 387390.6] |
| jitter-20-adaptive | upstream-tun | 3 | 1.510 [1.450, 1.530] | 25.2 [24.2, 25.5] | 219909.7 [211171.6, 222822.4] |
| jitter-40-adaptive | our-tun | 3 | 2.390 [2.060, 7.600] | 39.8 [34.3, 126.7] | 348069.0 [300009.2, 1106830.2] |
| jitter-40-adaptive | upstream-tun | 3 | 2.500 [1.290, 2.820] | 41.7 [21.5, 47.0] | 364088.9 [187869.9, 410692.3] |
| loss-00-adaptive | our-tun | 3 | 2.480 [2.460, 4.610] | 31.0 [30.7, 57.6] | 270882.1 [268697.6, 503534.9] |
| loss-00-adaptive | upstream-tun | 3 | 3.500 [1.110, 8.470] | 43.7 [13.9, 105.9] | 382293.3 [121241.6, 925149.9] |
| loss-01-adaptive | our-tun | 3 | 1.930 [1.900, 9.630] | 24.1 [23.7, 120.4] | 210807.5 [207530.7, 1051852.8] |
| loss-01-adaptive | upstream-tun | 3 | 1.360 [0.530, 7.340] | 17.0 [6.6, 91.7] | 148548.3 [57890.1, 801723.7] |
| loss-05-adaptive | our-tun | 3 | 3.890 [1.990, 6.450] | 48.6 [24.9, 80.6] | 424891.7 [217361.1, 704512.0] |
| loss-05-adaptive | upstream-tun | 3 | 1.910 [0.780, 3.540] | 23.9 [9.7, 44.2] | 208622.9 [85207.5, 386662.4] |
| loss-10-adaptive | our-tun | 3 | 2.460 [2.320, 5.510] | 30.7 [29.0, 68.9] | 268697.6 [253405.9, 601838.9] |
| loss-10-adaptive | upstream-tun | 3 | 2.150 [1.390, 2.850] | 26.9 [17.4, 35.6] | 234837.3 [151825.1, 311296.0] |
| loss-20-adaptive | our-tun | 3 | 3.700 [2.320, 3.800] | 46.2 [29.0, 47.5] | 404138.7 [253405.9, 415061.3] |
| loss-20-adaptive | upstream-tun | 3 | 1.500 [1.420, 9.210] | 18.7 [17.7, 115.1] | 164725.4 [156569.7, 1007993.6] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 1.510 [1.400, 7.990] | 12.6 [11.7, 66.6] | 240119.8 [222992.8, 1272884.0] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 4.980 [2.270, 6.470] | 41.5 [18.9, 53.9] | 791486.1 [360646.6, 1027735.4] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 6.150 [5.690, 7.210] | 43.9 [40.6, 51.5] | 979754.2 [905151.6, 1147994.6] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 2.230 [1.870, 4.290] | 15.9 [13.4, 30.6] | 354356.0 [297204.6, 680955.3] |
| reorder-25-adaptive | our-tun | 3 | 2.370 [2.340, 2.720] | 39.5 [39.0, 45.3] | 345156.3 [340787.2, 396128.7] |
| reorder-25-adaptive | upstream-tun | 3 | 1.940 [1.340, 5.420] | 32.3 [22.3, 90.3] | 282533.0 [195151.6, 789344.7] |
| rtt-100-adaptive | our-tun | 3 | 1.400 [1.230, 2.530] | 23.3 [20.5, 42.2] | 203889.8 [179131.7, 368458.0] |
| rtt-100-adaptive | upstream-tun | 3 | 0.320 [0.190, 1.110] | 5.3 [3.2, 18.5] | 46603.4 [27670.8, 161655.5] |
| rtt-20-adaptive | our-tun | 3 | 1.760 [1.340, 6.760] | 29.3 [22.3, 112.7] | 256318.6 [195151.6, 984496.4] |
| rtt-20-adaptive | upstream-tun | 3 | 0.490 [0.230, 1.390] | 8.2 [3.8, 23.2] | 71361.4 [33496.2, 202433.4] |
| rtt-200-adaptive | our-tun | 3 | 1.300 [1.140, 6.190] | 21.7 [19.0, 103.2] | 189326.2 [166024.5, 901484.1] |
| rtt-200-adaptive | upstream-tun | 3 | 6.170 [3.950, 6.610] | 102.8 [65.8, 110.2] | 898571.4 [575260.4, 962651.0] |
| throughput-clean-adaptive | our-tun | 3 | 26.530 [26.500, 26.630] | 331.6 [331.2, 332.9] | 100149.1 [98925.4, 100234.4] |
| throughput-clean-adaptive | upstream-tun | 3 | 26.400 [26.340, 26.670] | 330.0 [329.2, 333.3] | 79823.8 [79266.2, 80112.3] |
| throughput-clean-base | our-tun | 3 | 27.020 [26.970, 27.050] | 337.7 [337.1, 338.1] | 90100.0 [89292.0, 91380.5] |
| throughput-clean-base | upstream-tun | 3 | 27.070 [27.060, 27.210] | 338.4 [338.2, 340.1] | 71498.9 [70828.8, 71898.7] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 187869.87 [186413.51, 189326.22] | 302921.96 [292727.47, 330592.71] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 160.07 [159.64, 160.19] | 160.24 [160.20, 160.98] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.23 [148.14, 148.56] | 148.23 [148.19, 148.28] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 155.03 [154.78, 155.24] | 155.23 [155.10, 155.31] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.20 [156.97, 157.60] | 157.56 [157.36, 157.67] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 21.50 [21.33, 21.67] | 34.67 [33.50, 37.83] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 192238.93 [186413.51, 192238.93] | 291271.11 [278163.91, 291271.11] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 239.25 [239.12, 239.35] | 239.73 [238.67, 239.96] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 222.71 [222.65, 222.79] | 222.19 [221.84, 222.70] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.44 [232.29, 232.55] | 232.52 [232.22, 232.59] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.51 [235.38, 235.63] | 235.90 [235.32, 236.16] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 22.00 [21.33, 22.00] | 33.33 [31.83, 33.33] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 192238.93 [185685.33, 195515.73] | 275251.20 [269789.87, 288358.40] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 121.56 [121.39, 122.52] | 125.57 [125.47, 125.93] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.42 [120.42, 120.43] | 120.45 [120.45, 120.46] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.46 [120.45, 120.46] | 120.56 [120.54, 120.57] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.57 [120.53, 120.59] | 120.72 [120.68, 120.88] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 22.00 [21.25, 22.37] | 31.50 [30.87, 33.00] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 203161.60 [202069.33, 209715.20] | 285081.60 [281804.80, 287266.13] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 251.07 [249.72, 259.72] | 281.21 [277.73, 282.37] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.42 [120.42, 120.44] | 120.46 [120.46, 120.47] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 127.35 [126.65, 127.69] | 128.44 [127.77, 128.64] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 133.67 [133.60, 134.58] | 134.17 [133.98, 134.39] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 23.25 [23.12, 24.00] | 32.62 [32.25, 32.87] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 212992.00 [208649.01, 220637.87] | 283989.33 [277435.73, 285081.60] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 291.44 [277.47, 517.77] | 279.10 [274.97, 282.76] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.83 [120.56, 122.03] | 121.90 [121.58, 122.75] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 138.20 [134.69, 156.95] | 134.69 [133.35, 134.96] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 162.08 [159.70, 187.57] | 141.68 [138.35, 160.89] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 24.37 [23.87, 25.25] | 32.50 [31.75, 32.62] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 229376.00 [225006.93, 233745.07] | 276343.47 [268697.60, 281804.80] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 284.53 [273.34, 307.59] | 373.50 [310.21, 513.61] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.40 [124.08, 124.61] | 126.47 [125.37, 126.75] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 135.37 [134.68, 135.60] | 137.05 [134.77, 139.47] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 160.09 [158.61, 164.92] | 140.38 [138.04, 152.19] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 26.25 [25.75, 26.75] | 31.62 [30.75, 32.25] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 245989.93 [242572.79, 250630.33] | 276343.47 [270882.13, 281804.80] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.55 [9.51, 9.58] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.99 [0.99, 1.00] | 1.00 [1.00, 1.00] | above_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 650.46 [561.44, 656.60] | 277.21 [184.96, 511.54] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 129.36 [128.43, 129.66] | 128.80 [127.91, 128.99] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 168.64 [168.14, 176.24] | 137.33 [135.62, 137.75] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 290.60 [285.14, 292.59] | 141.09 [137.53, 146.99] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 28.00 [27.50, 28.62] | 31.62 [31.00, 32.25] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 246256.48 [239988.75, 255742.50] | 302633.13 [289943.53, 303727.66] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.39 [4.39, 4.40] | below_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.91 [0.91, 0.92] | below_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3737.00 [3737.00, 3740.00] | 3738.00 [3738.00, 3739.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 123.09 [121.83, 123.32] | 130.62 [130.38, 141.06] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 155.84 [149.71, 155.88] | 151.42 [141.50, 152.01] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.42 [40.42, 40.44] | 40.46 [40.46, 40.47] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.47 [40.46, 40.48] | 40.53 [40.53, 40.54] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 45.98 [41.79, 45.99] | 50.89 [50.87, 53.96] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.92 [12.58, 13.42] | 15.83 [15.17, 15.92] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 255882.04 [255556.67, 257424.55] | 304115.06 [292702.81, 336143.32] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.77] | 3.76 [3.76, 3.77] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.78] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3736.00 [3733.00, 3739.00] | 3737.00 [3736.00, 3738.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.08 [121.21, 122.33] | 131.35 [129.74, 138.32] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 157.76 [149.73, 165.62] | 151.02 [146.80, 151.95] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.42 [40.42, 40.42] | 40.48 [40.47, 40.48] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.47 [40.47, 40.48] | 40.51 [40.51, 40.54] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 61.73 [49.86, 69.22] | 54.28 [53.38, 54.36] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.50 [11.50, 11.57] | 13.64 [13.14, 15.07] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 202433.42 [202433.42, 211171.56] | 313116.44 [289814.76, 337874.49] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.35 [50.26, 50.39] | 50.65 [50.36, 53.13] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.81 [44.80, 44.91] | 44.69 [44.64, 44.75] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 48.13 [48.01, 48.17] | 48.11 [48.08, 48.15] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.17 [49.14, 49.21] | 49.26 [49.17, 49.26] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 23.17 [23.17, 24.17] | 35.83 [33.17, 38.67] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 184957.16 [180588.09, 189326.22] | 300009.24 [288358.40, 311660.09] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 101.79 [101.22, 102.02] | 106.44 [105.97, 106.49] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.42 [100.41, 100.42] | 100.45 [100.45, 100.45] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.44 [100.44, 100.46] | 100.57 [100.53, 100.60] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.54 [100.52, 100.61] | 100.84 [100.67, 100.93] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 21.17 [20.67, 21.67] | 34.33 [33.00, 35.67] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 184957.16 [182044.44, 184957.16] | 275251.20 [266513.07, 308747.38] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 21.72 [21.37, 21.89] | 25.72 [25.47, 26.11] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.41 [20.41, 20.42] | 20.45 [20.45, 20.47] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.44 [20.44, 20.45] | 20.55 [20.53, 20.60] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.53 [20.53, 20.54] | 20.69 [20.63, 20.69] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 21.17 [20.83, 21.17] | 31.50 [30.50, 35.33] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 200977.07 [196608.00, 205346.13] | 301465.60 [300009.24, 314572.80] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.92 [201.71, 202.32] | 205.79 [205.61, 206.18] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.44 [200.42, 200.44] | 200.46 [200.45, 200.47] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.47 [200.46, 200.47] | 200.54 [200.54, 200.55] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.56 [200.54, 200.58] | 200.62 [200.61, 200.96] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 23.00 [22.50, 23.50] | 34.50 [34.33, 36.00] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 56987.56 [56822.20, 57223.10] | 73522.92 [72599.95, 75156.90] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 349.04 [346.00, 349.22] | 278.81 [277.21, 281.21] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 16.85 [15.00, 25.81] | 45.84 [37.59, 55.22] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 6.09 [5.71, 6.12] | 7.54 [7.51, 7.63] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 9.08 [8.68, 9.24] | 11.93 [11.91, 12.14] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 10.69 [10.19, 11.07] | 15.67 [15.33, 18.90] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 237.24 [234.37, 238.10] | 244.36 [243.37, 248.36] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 48664.45 [48510.01, 49287.52] | 63699.59 [63686.20, 65271.78] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 399.04 [394.59, 400.75] | 314.80 [310.05, 316.69] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 13.88 [13.77, 17.76] | 24.53 [14.18, 25.37] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 5.01 [4.96, 5.09] | 6.62 [6.57, 6.76] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 7.76 [7.72, 7.87] | 10.04 [9.72, 10.07] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 9.31 [9.18, 9.48] | 12.01 [11.21, 12.32] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 231.75 [231.49, 231.84] | 240.48 [238.99, 241.25] | above_baseline_range / regression_signal |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
