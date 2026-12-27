# Tsubasa parity benchmark report

Generated: 2026-12-27T01:44:38Z

- Suite: `netem`; rounds requested: 3; scenario count: 18
- Host: Linux 7.0.0-1024-azure x86_64 / x86_64; kernel: 7.0.0-1024-azure; CPU count: 4
- CPU model: AMD EPYC 9V45 96-Core Processor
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
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.69 [3.69, 3.69] | 96.08 [96.06, 96.08] | 40.33 [40.33, 40.33] | 40.36 [40.35, 40.36] | 40.70 [40.67, 40.75] |
| jitter-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 147.93 [147.92, 148.04] | 154.76 [154.74, 154.98] | 157.08 [156.76, 157.08] |
| jitter-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.40 [148.09, 148.74] | 154.97 [154.92, 155.17] | 157.15 [157.13, 157.17] |
| jitter-40-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.25 [222.03, 222.43] | 232.06 [231.85, 232.29] | 235.42 [235.30, 235.57] |
| jitter-40-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.91 [222.57, 223.13] | 232.56 [232.30, 232.63] | 235.56 [235.04, 235.59] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.31 [120.31, 120.31] | 120.41 [120.36, 120.49] | 120.86 [120.72, 120.96] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.32 [120.31, 120.32] | 120.35 [120.34, 120.40] | 120.66 [120.43, 120.76] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.32 [120.31, 120.32] | 128.84 [127.50, 129.47] | 139.51 [132.57, 148.22] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.32 [120.32, 120.32] | 127.48 [127.44, 128.99] | 134.43 [133.54, 150.55] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.21 [121.91, 122.47] | 134.93 [134.58, 136.33] | 143.12 [139.16, 155.52] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.49 [120.42, 121.44] | 133.44 [132.72, 134.09] | 149.07 [143.70, 157.33] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 125.54 [125.12, 127.09] | 134.84 [134.71, 139.89] | 143.37 [136.88, 160.05] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.46 [124.11, 124.47] | 134.49 [133.92, 134.69] | 149.37 [136.20, 153.12] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 128.03 [127.99, 128.36] | 135.98 [135.82, 136.36] | 141.14 [138.39, 151.10] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.59, 9.60] | 100.00 [99.94, 100.00] | 127.67 [127.52, 128.24] | 136.90 [136.74, 166.36] | 169.08 [161.72, 280.13] |
| proxy-tcp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-tcp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| proxy-udp-adaptive | adaptive | our-tun | 0 | — | — | — | — | — |
| proxy-udp-adaptive | adaptive | upstream-tun | 0 | — | — | — | — | — |
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.39 [4.39, 4.40] | 91.47 [91.40, 91.65] | 40.32 [40.32, 40.32] | 40.36 [40.36, 40.38] | 47.22 [47.22, 54.12] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.67 [91.62, 91.68] | 40.32 [40.32, 40.32] | 40.36 [40.35, 40.39] | 43.76 [41.39, 45.63] |
| recovery-blackout-3s-adaptive | adaptive | our-tun | 3 | 3.76 [3.76, 3.76] | 78.39 [78.34, 78.41] | 40.32 [40.31, 40.32] | 40.36 [40.36, 40.37] | 45.10 [44.47, 46.91] |
| recovery-blackout-3s-adaptive | adaptive | upstream-tun | 3 | 3.77 [3.77, 3.78] | 78.53 [78.51, 78.66] | 40.32 [40.32, 40.33] | 40.36 [40.36, 40.42] | 41.61 [41.12, 55.58] |
| reorder-25-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.51 [44.44, 44.53] | 47.94 [47.88, 47.96] | 49.04 [48.97, 49.11] |
| reorder-25-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.67 [44.66, 44.75] | 48.00 [47.96, 48.05] | 49.06 [49.05, 49.10] |
| rtt-100-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.32 [100.32, 100.32] | 100.39 [100.36, 100.41] | 100.86 [100.41, 100.96] |
| rtt-100-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.32 [100.32, 100.32] | 100.35 [100.34, 100.50] | 100.43 [100.42, 100.81] |
| rtt-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.32 [20.31, 20.32] | 20.39 [20.36, 20.41] | 20.49 [20.40, 20.95] |
| rtt-20-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.32 [20.31, 20.33] | 20.34 [20.34, 20.37] | 20.43 [20.42, 20.69] |
| rtt-200-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.32 [200.31, 200.32] | 200.40 [200.36, 200.48] | 200.83 [200.42, 200.92] |
| rtt-200-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.32 [200.32, 200.33] | 200.38 [200.36, 200.42] | 200.68 [200.44, 200.69] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 501.88 [496.58, 507.64] | 100.00 [100.00, 100.00] | 4.30 [4.28, 4.35] | 7.57 [7.46, 7.77] | 9.59 [9.50, 10.38] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 534.74 [516.21, 558.86] | 100.00 [100.00, 100.00] | 4.09 [3.91, 4.25] | 6.40 [6.15, 6.71] | 7.66 [7.37, 8.07] |
| throughput-clean-base | base | our-tun | 3 | 552.56 [549.41, 576.79] | 100.00 [100.00, 100.00] | 3.98 [3.81, 3.99] | 6.33 [5.99, 6.40] | 7.55 [7.08, 7.68] |
| throughput-clean-base | base | upstream-tun | 3 | 652.27 [634.63, 670.51] | 100.00 [100.00, 100.00] | 3.23 [3.09, 3.31] | 5.07 [4.95, 5.28] | 6.05 [5.95, 6.43] |

## CPU accounting and fault recovery

**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-udp-block-auto | upstream-tun | 3 | 1.370 [1.320, 1.400] | 5.3 [5.1, 5.4] | 119808.3 [115435.7, 122456.3] | 1083.4 [1082.4, 1086.4] | — |
| jitter-20-adaptive | our-tun | 3 | 0.950 [0.930, 0.980] | 15.8 [15.5, 16.3] | 138353.8 [135441.1, 142722.8] | — | — |
| jitter-20-adaptive | upstream-tun | 3 | 0.800 [0.740, 0.810] | 13.3 [12.3, 13.5] | 116508.4 [107770.3, 117964.8] | — | — |
| jitter-40-adaptive | our-tun | 3 | 0.940 [0.880, 1.000] | 15.7 [14.7, 16.7] | 136897.4 [128159.3, 145635.6] | — | — |
| jitter-40-adaptive | upstream-tun | 3 | 0.730 [0.730, 0.760] | 12.2 [12.2, 12.7] | 106314.0 [106314.0, 110683.0] | — | — |
| loss-00-adaptive | our-tun | 3 | 1.090 [0.990, 1.170] | 13.6 [12.4, 14.6] | 119057.1 [108134.4, 127795.2] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 0.940 [0.930, 1.000] | 11.7 [11.6, 12.5] | 102673.1 [101580.8, 109226.7] | — | — |
| loss-01-adaptive | our-tun | 3 | 1.200 [1.110, 1.310] | 15.0 [13.9, 16.4] | 131072.0 [121241.6, 143086.9] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.080 [1.020, 1.100] | 13.5 [12.7, 13.7] | 117964.8 [111411.2, 120149.3] | — | — |
| loss-05-adaptive | our-tun | 3 | 1.290 [1.280, 1.440] | 16.1 [16.0, 18.0] | 140902.4 [139810.1, 157286.4] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 1.170 [1.050, 1.190] | 14.6 [13.1, 14.9] | 127795.2 [114688.0, 129979.7] | — | — |
| loss-10-adaptive | our-tun | 3 | 1.430 [1.330, 1.440] | 17.9 [16.6, 18.0] | 156194.1 [145271.5, 157286.4] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 1.290 [1.190, 1.350] | 16.1 [14.9, 16.9] | 140902.4 [129979.7, 147456.0] | — | — |
| loss-20-adaptive | our-tun | 3 | 1.400 [1.240, 1.430] | 17.5 [15.5, 17.9] | 152917.3 [135441.1, 156194.1] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 1.460 [1.430, 1.480] | 18.2 [17.9, 18.5] | 159470.9 [156291.8, 161655.5] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.830 [0.800, 0.850] | 6.9 [6.7, 7.1] | 132251.1 [127123.2, 135339.2] | 134.5 [132.6, 141.2] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.880 [0.870, 0.890] | 7.3 [7.2, 7.4] | 139810.1 [138296.8, 141373.2] | 123.0 [122.3, 123.1] | — |
| recovery-blackout-3s-adaptive | our-tun | 3 | 0.890 [0.870, 0.910] | 6.4 [6.2, 6.5] | 141682.2 [138624.7, 144918.9] | 131.3 [128.1, 131.8] | — |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.980 [0.950, 1.000] | 7.0 [6.8, 7.1] | 155811.0 [151013.8, 158702.0] | 122.2 [121.4, 123.1] | — |
| reorder-25-adaptive | our-tun | 3 | 1.210 [1.170, 1.220] | 20.2 [19.5, 20.3] | 176219.0 [170393.6, 177675.4] | — | — |
| reorder-25-adaptive | upstream-tun | 3 | 0.840 [0.780, 0.890] | 14.0 [13.0, 14.8] | 122333.9 [113595.7, 129615.6] | — | — |
| rtt-100-adaptive | our-tun | 3 | 0.960 [0.930, 1.000] | 16.0 [15.5, 16.7] | 139810.1 [135441.1, 145635.6] | — | — |
| rtt-100-adaptive | upstream-tun | 3 | 0.770 [0.740, 0.810] | 12.8 [12.3, 13.5] | 112139.4 [107770.3, 117964.8] | — | — |
| rtt-20-adaptive | our-tun | 3 | 0.920 [0.890, 1.180] | 15.3 [14.8, 19.7] | 133984.7 [129615.6, 171850.0] | — | — |
| rtt-20-adaptive | upstream-tun | 3 | 0.750 [0.720, 0.790] | 12.5 [12.0, 13.2] | 109226.7 [104857.6, 115052.1] | — | — |
| rtt-200-adaptive | our-tun | 3 | 0.980 [0.960, 1.090] | 16.3 [16.0, 18.2] | 142722.8 [139810.1, 158742.8] | — | — |
| rtt-200-adaptive | upstream-tun | 3 | 0.770 [0.750, 0.800] | 12.8 [12.5, 13.3] | 112139.4 [109226.7, 116508.4] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 18.220 [18.090, 18.400] | 227.7 [226.1, 230.0] | 37793.0 [37635.0, 38852.9] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 18.440 [18.330, 19.120] | 230.5 [229.1, 239.0] | 37456.9 [34391.8, 37491.0] | — | — |
| throughput-clean-base | our-tun | 3 | 18.110 [17.970, 18.220] | 226.4 [224.6, 227.7] | 34296.0 [33123.2, 34365.3] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.300 [18.160, 18.600] | 228.7 [227.0, 232.5] | 29900.8 [28618.2, 30004.8] | — | — |

**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.

| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |
|---|---|---:|---:|---:|---:|
| carrier-udp-block-auto | upstream-tun | 3 | 1.340 [0.600, 5.770] | 5.2 [2.3, 22.2] | 117184.7 [52481.3, 504594.0] |
| jitter-20-adaptive | our-tun | 3 | 1.130 [1.120, 1.160] | 18.8 [18.7, 19.3] | 164568.2 [163111.8, 168937.2] |
| jitter-20-adaptive | upstream-tun | 3 | 0.850 [0.730, 1.160] | 14.2 [12.2, 19.3] | 123790.2 [106314.0, 168937.2] |
| jitter-40-adaptive | our-tun | 3 | 1.230 [1.060, 1.230] | 20.5 [17.7, 20.5] | 179131.7 [154373.7, 179131.7] |
| jitter-40-adaptive | upstream-tun | 3 | 0.760 [0.750, 0.920] | 12.7 [12.5, 15.3] | 110683.0 [109226.7, 133984.7] |
| loss-00-adaptive | our-tun | 3 | 0.950 [0.890, 1.050] | 11.9 [11.1, 13.1] | 103765.3 [97211.7, 114688.0] |
| loss-00-adaptive | upstream-tun | 3 | 0.600 [0.430, 1.640] | 7.5 [5.4, 20.5] | 65536.0 [46967.5, 179131.7] |
| loss-01-adaptive | our-tun | 3 | 0.910 [0.820, 2.200] | 11.4 [10.2, 27.5] | 99396.3 [89565.9, 240298.7] |
| loss-01-adaptive | upstream-tun | 3 | 0.310 [0.200, 4.970] | 3.9 [2.5, 62.1] | 33860.3 [21845.3, 542856.5] |
| loss-05-adaptive | our-tun | 3 | 1.400 [1.180, 3.440] | 17.5 [14.7, 43.0] | 152917.3 [128887.5, 375739.7] |
| loss-05-adaptive | upstream-tun | 3 | 0.760 [0.760, 2.560] | 9.5 [9.5, 32.0] | 83012.3 [83012.3, 279620.3] |
| loss-10-adaptive | our-tun | 3 | 1.450 [1.240, 1.590] | 18.1 [15.5, 19.9] | 158378.7 [135441.1, 173670.4] |
| loss-10-adaptive | upstream-tun | 3 | 1.300 [0.390, 1.610] | 16.2 [4.9, 20.1] | 141994.7 [42598.4, 175854.9] |
| loss-20-adaptive | our-tun | 3 | 1.740 [1.350, 9.090] | 21.7 [16.9, 113.6] | 190054.4 [147456.0, 992870.4] |
| loss-20-adaptive | upstream-tun | 3 | 1.850 [0.860, 2.040] | 23.1 [10.7, 25.5] | 202069.3 [93993.7, 222822.4] |
| recovery-blackout-1s-adaptive | our-tun | 3 | 0.860 [0.650, 1.240] | 7.2 [5.4, 10.3] | 136657.5 [103570.1, 197436.0] |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 0.440 [0.290, 0.740] | 3.7 [2.4, 6.2] | 69905.1 [46065.4, 117631.8] |
| recovery-blackout-3s-adaptive | our-tun | 3 | 0.890 [0.830, 0.970] | 6.4 [5.9, 6.9] | 141682.2 [132178.8, 154558.5] |
| recovery-blackout-3s-adaptive | upstream-tun | 3 | 0.540 [0.420, 5.630] | 3.9 [3.0, 40.2] | 85839.4 [66654.8, 895118.1] |
| reorder-25-adaptive | our-tun | 3 | 1.370 [1.300, 1.500] | 22.8 [21.7, 25.0] | 199520.7 [189326.2, 218453.3] |
| reorder-25-adaptive | upstream-tun | 3 | 0.970 [0.770, 7.870] | 16.2 [12.8, 131.2] | 141266.5 [112139.4, 1146151.8] |
| rtt-100-adaptive | our-tun | 3 | 0.780 [0.640, 1.830] | 13.0 [10.7, 30.5] | 113595.7 [93206.8, 266513.1] |
| rtt-100-adaptive | upstream-tun | 3 | 0.200 [0.100, 0.360] | 3.3 [1.7, 6.0] | 29127.1 [14563.6, 52428.8] |
| rtt-20-adaptive | our-tun | 3 | 1.250 [0.630, 1.610] | 20.8 [10.5, 26.8] | 182044.4 [91750.4, 234473.2] |
| rtt-20-adaptive | upstream-tun | 3 | 0.620 [0.210, 4.520] | 10.3 [3.5, 75.3] | 90294.0 [30583.5, 658272.7] |
| rtt-200-adaptive | our-tun | 3 | 1.510 [0.800, 5.220] | 25.2 [13.3, 87.0] | 219909.7 [116508.4, 760217.6] |
| rtt-200-adaptive | upstream-tun | 3 | 0.290 [0.190, 6.080] | 4.8 [3.2, 101.3] | 42234.3 [27670.8, 885464.2] |
| throughput-clean-adaptive | our-tun | 3 | 24.560 [23.980, 24.570] | 307.0 [299.7, 307.1] | 50751.5 [50098.1, 51860.2] |
| throughput-clean-adaptive | upstream-tun | 3 | 24.280 [24.180, 25.230] | 303.5 [302.2, 315.4] | 49116.4 [45555.6, 49471.7] |
| throughput-clean-base | our-tun | 3 | 24.900 [24.500, 25.020] | 311.2 [306.2, 312.7] | 46758.6 [45485.3, 47250.0] |
| throughput-clean-base | upstream-tun | 3 | 25.720 [25.310, 26.060] | 321.5 [316.4, 325.7] | 41346.7 [39580.7, 43057.6] |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| jitter-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 116508.44 [107770.31, 117964.80] | 138353.78 [135441.07, 142722.84] | above_baseline_range / regression_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 160.00 [159.71, 160.03] | 159.78 [159.34, 159.98] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 148.40 [148.09, 148.74] | 147.93 [147.92, 148.04] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 154.97 [154.92, 155.17] | 154.76 [154.74, 154.98] | overlapping_ranges / within_variance |
| jitter-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.15 [157.13, 157.17] | 157.08 [156.76, 157.08] | below_baseline_range / improvement_signal |
| jitter-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.33 [12.33, 13.50] | 15.83 [15.50, 16.33] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 106313.96 [106313.96, 110683.02] | 136897.42 [128159.29, 145635.56] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_max_ms | 239.07 [238.97, 239.12] | 239.25 [239.23, 239.33] | above_baseline_range / regression_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 222.91 [222.57, 223.13] | 222.25 [222.03, 222.43] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 232.56 [232.30, 232.63] | 232.06 [231.85, 232.29] | below_baseline_range / improvement_signal |
| jitter-40-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 235.56 [235.04, 235.59] | 235.42 [235.30, 235.57] | overlapping_ranges / within_variance |
| jitter-40-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.17 [12.17, 12.67] | 15.67 [14.67, 16.67] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 102673.07 [101580.80, 109226.67] | 119057.07 [108134.40, 127795.20] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 122.02 [121.93, 123.65] | 125.80 [125.19, 126.55] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.32 [120.31, 120.32] | 120.31 [120.31, 120.31] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.35 [120.34, 120.40] | 120.41 [120.36, 120.49] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.66 [120.43, 120.76] | 120.86 [120.72, 120.96] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 11.75 [11.62, 12.50] | 13.62 [12.37, 14.62] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 117964.80 [111411.20, 120149.33] | 131072.00 [121241.60, 143086.93] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 259.52 [255.56, 259.55] | 274.45 [136.23, 281.81] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.32 [120.32, 120.32] | 120.32 [120.31, 120.32] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 127.48 [127.44, 128.99] | 128.84 [127.50, 129.47] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 134.43 [133.54, 150.55] | 139.51 [132.57, 148.22] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 13.50 [12.75, 13.75] | 15.00 [13.87, 16.37] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 127795.20 [114688.00, 129979.73] | 140902.40 [139810.13, 157286.40] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 272.34 [261.42, 272.37] | 287.36 [142.76, 294.22] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.49 [120.42, 121.44] | 122.21 [121.91, 122.47] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 133.44 [132.72, 134.09] | 134.93 [134.58, 136.33] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 149.07 [143.70, 157.33] | 143.12 [139.16, 155.52] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 14.62 [13.12, 14.87] | 16.12 [16.00, 18.00] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 140902.40 [129979.73, 147456.00] | 156194.13 [145271.47, 157286.40] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 273.40 [263.59, 273.97] | 286.27 [278.49, 368.10] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.46 [124.11, 124.47] | 125.54 [125.12, 127.09] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 134.49 [133.92, 134.69] | 134.84 [134.71, 139.89] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 149.37 [136.20, 153.12] | 143.37 [136.88, 160.05] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 16.12 [14.87, 16.87] | 17.87 [16.62, 18.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 159470.93 [156291.82, 161655.47] | 152917.33 [135441.07, 156194.13] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.59, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 531.76 [520.63, 652.18] | 280.08 [277.01, 377.13] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 127.67 [127.52, 128.24] | 128.03 [127.99, 128.36] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 136.90 [136.74, 166.36] | 135.98 [135.82, 136.36] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 169.08 [161.72, 280.13] | 141.14 [138.39, 151.10] | below_baseline_range / improvement_signal |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 18.25 [17.87, 18.50] | 17.50 [15.50, 17.87] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 139810.13 [138296.82, 141373.18] | 132251.11 [127123.23, 135339.16] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.39 [4.39, 4.40] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.91 [0.91, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3738.00 [3737.00, 3741.00] | 3739.00 [3737.00, 3740.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.98 [122.30, 123.05] | 134.50 [132.56, 141.25] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 153.85 [147.64, 155.58] | 144.08 [142.11, 162.07] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.32 [40.32, 40.32] | 40.32 [40.32, 40.32] | below_baseline_range / improvement_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.36 [40.35, 40.39] | 40.36 [40.36, 40.38] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 43.76 [41.39, 45.63] | 47.22 [47.22, 54.12] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 7.33 [7.25, 7.42] | 6.92 [6.67, 7.08] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 155810.97 [151013.77, 158702.02] | 141682.25 [138624.65, 144918.92] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.78] | 3.76 [3.76, 3.76] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.78] | below_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3738.00 [3736.00, 3739.00] | 3740.00 [3739.00, 3741.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | recovery_ms | 122.23 [121.37, 123.10] | 131.33 [128.10, 131.77] | above_baseline_range / regression_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 149.55 [147.62, 165.50] | 150.59 [132.12, 150.83] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.32 [40.32, 40.33] | 40.32 [40.31, 40.32] | below_baseline_range / improvement_signal |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.36 [40.36, 40.42] | 40.36 [40.36, 40.37] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 41.61 [41.12, 55.58] | 45.10 [44.47, 46.91] | overlapping_ranges / within_variance |
| recovery-blackout-3s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 7.00 [6.79, 7.14] | 6.36 [6.21, 6.50] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 122333.87 [113595.73, 129615.64] | 176219.02 [170393.60, 177675.38] | above_baseline_range / regression_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_max_ms | 50.20 [50.18, 50.30] | 51.73 [50.23, 53.52] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 44.67 [44.66, 44.75] | 44.51 [44.44, 44.53] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 48.00 [47.96, 48.05] | 47.94 [47.88, 47.96] | below_baseline_range / improvement_signal |
| reorder-25-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 49.06 [49.05, 49.10] | 49.04 [48.97, 49.11] | overlapping_ranges / within_variance |
| reorder-25-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 14.00 [13.00, 14.83] | 20.17 [19.50, 20.33] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 112139.38 [107770.31, 117964.80] | 139810.13 [135441.07, 145635.56] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_max_ms | 101.37 [101.08, 101.56] | 105.38 [105.08, 105.54] | above_baseline_range / regression_signal |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 100.32 [100.32, 100.32] | 100.32 [100.32, 100.32] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 100.35 [100.34, 100.50] | 100.39 [100.36, 100.41] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 100.43 [100.42, 100.81] | 100.86 [100.41, 100.96] | overlapping_ranges / within_variance |
| rtt-100-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.83 [12.33, 13.50] | 16.00 [15.50, 16.67] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 109226.67 [104857.60, 115052.09] | 133984.71 [129615.64, 171849.96] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 21.45 [20.69, 21.61] | 25.62 [24.75, 25.80] | above_baseline_range / regression_signal |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 20.32 [20.31, 20.33] | 20.32 [20.31, 20.32] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 20.34 [20.34, 20.37] | 20.39 [20.36, 20.41] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 20.43 [20.42, 20.69] | 20.49 [20.40, 20.95] | overlapping_ranges / within_variance |
| rtt-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.50 [12.00, 13.17] | 15.33 [14.83, 19.67] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 112139.38 [109226.67, 116508.44] | 142722.84 [139810.13, 158742.76] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_max_ms | 201.32 [200.83, 203.81] | 205.20 [204.55, 205.26] | above_baseline_range / regression_signal |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 200.32 [200.32, 200.33] | 200.32 [200.31, 200.32] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 200.38 [200.36, 200.42] | 200.40 [200.36, 200.48] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 200.68 [200.44, 200.69] | 200.83 [200.42, 200.92] | overlapping_ranges / within_variance |
| rtt-200-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 12.83 [12.50, 13.33] | 16.33 [16.00, 18.17] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 37456.86 [34391.83, 37491.02] | 37792.96 [37634.99, 38852.95] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 534.74 [516.21, 558.86] | 501.88 [496.58, 507.64] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 12.18 [11.35, 14.04] | 25.43 [13.82, 28.95] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 4.09 [3.91, 4.25] | 4.30 [4.28, 4.35] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 6.40 [6.15, 6.71] | 7.57 [7.46, 7.77] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 7.66 [7.37, 8.07] | 9.59 [9.50, 10.38] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 230.50 [229.12, 238.99] | 227.75 [226.11, 230.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 29900.78 [28618.24, 30004.84] | 34296.00 [33123.16, 34365.34] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 652.27 [634.63, 670.51] | 552.56 [549.41, 576.79] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 10.11 [8.73, 10.56] | 13.57 [10.06, 14.66] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 3.23 [3.09, 3.31] | 3.98 [3.81, 3.99] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 5.07 [4.95, 5.28] | 6.33 [5.99, 6.40] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 6.05 [5.95, 6.43] | 7.55 [7.08, 7.68] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 228.75 [227.00, 232.50] | 226.36 [224.62, 227.75] | overlapping_ranges / within_variance |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
