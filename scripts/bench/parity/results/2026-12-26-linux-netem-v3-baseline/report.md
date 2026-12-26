# Tsubasa parity benchmark report

Generated: 2026-12-26T21:28:36Z

- Suite: `netem`; rounds requested: 3; scenario count: 25
- Host: Linux 7.0.0-1024-azure x86_64 / x86_64; kernel: 7.0.0-1024-azure; CPU count: 4
- CPU model: AMD EPYC 7763 64-Core Processor
- Hostname: runnervmee2he
- netem available: True; running as root: True
- Adapters: `upstream-tun` (tun, carriers: udp,fake-tcp,auto), `our-tun` (tun, carriers: udp)

## Scenario matrix

| Scenario | Setting | Transport | Impairment / fault |
|---|---|---|---|
| throughput-clean-base | base | udp | netns, no qdisc |
| throughput-clean-fec | fec | udp | netns, no qdisc |
| throughput-clean-adaptive | adaptive | udp | netns, no qdisc |
| loss-00-fec | fec | udp | delay 60ms, rate 100 Mbit |
| loss-00-adaptive | adaptive | udp | delay 60ms, rate 100 Mbit |
| loss-01-fec | fec | udp | delay 60ms, loss 1%, rate 100 Mbit |
| loss-01-adaptive | adaptive | udp | delay 60ms, loss 1%, rate 100 Mbit |
| loss-05-fec | fec | udp | delay 60ms, loss 5%, rate 100 Mbit |
| loss-05-adaptive | adaptive | udp | delay 60ms, loss 5%, rate 100 Mbit |
| loss-10-fec | fec | udp | delay 60ms, loss 10%, rate 100 Mbit |
| loss-10-adaptive | adaptive | udp | delay 60ms, loss 10%, rate 100 Mbit |
| loss-20-fec | fec | udp | delay 60ms, loss 20%, rate 100 Mbit |
| loss-20-adaptive | adaptive | udp | delay 60ms, loss 20%, rate 100 Mbit |
| reorder-25-fec | fec | udp | delay 20ms ±5ms, reorder 25%/50%, rate 100 Mbit |
| rtt-20-fec | fec | udp | delay 10ms, rate 100 Mbit |
| rtt-100-fec | fec | udp | delay 50ms, rate 100 Mbit |
| rtt-200-fec | fec | udp | delay 100ms, rate 100 Mbit |
| jitter-20-fec | fec | udp | delay 60ms ±20ms, rate 100 Mbit |
| jitter-40-fec | fec | udp | delay 80ms ±40ms, rate 100 Mbit |
| recovery-blackout-1s-fec | fec | udp | delay 20ms, rate 100 Mbit, blackout 1.0s at t=3.5s |
| recovery-blackout-1s-adaptive | adaptive | udp | delay 20ms, rate 100 Mbit, blackout 1.0s at t=3.5s |
| recovery-blackout-3s-fec | fec | udp | delay 20ms, rate 100 Mbit, blackout 3.0s at t=3.5s |
| carrier-udp-block-auto | adaptive | auto | delay 20ms, rate 100 Mbit, UDP block at t=6.0s |
| proxy-tcp-fec | fec | udp | delay 20ms, rate 100 Mbit |
| proxy-udp-fec | fec | udp | delay 20ms, rate 100 Mbit |

Run results: ok=135, skipped=15

Skipped/failed cases:
- `carrier-udp-block-auto` × `our-tun` round 1: skipped — adapter our-tun does not support carrier 'auto' (declared carriers: udp)
- `proxy-tcp-fec` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-fec` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-fec` × `upstream-tun` round 1: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-fec` × `our-tun` round 1: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `carrier-udp-block-auto` × `our-tun` round 2: skipped — adapter our-tun does not support carrier 'auto' (declared carriers: udp)
- `proxy-tcp-fec` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-fec` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-fec` × `our-tun` round 2: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-fec` × `upstream-tun` round 2: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `carrier-udp-block-auto` × `our-tun` round 3: skipped — adapter our-tun does not support carrier 'auto' (declared carriers: udp)
- `proxy-tcp-fec` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-tcp-fec` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-tcp' (declared apps: udp-echo)
- `proxy-udp-fec` × `upstream-tun` round 3: skipped — adapter upstream-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)
- `proxy-udp-fec` × `our-tun` round 3: skipped — adapter our-tun provides no workload for application mode 'socks5-udp' (declared apps: udp-echo)

## Delivery, throughput and latency

Cells: median [min, max] across completed rounds. Delivered Mbps counts unique measurement payload bytes echoed. RTT is the application round trip through the tunnel.

| Scenario | Setting | Adapter | n | Delivered Mbps | Delivery % | RTT p50 ms | RTT p95 ms | RTT p99 ms |
|---|---|---|---:|---:|---:|---:|---:|---:|
| carrier-udp-block-auto | adaptive | our-tun | 0 | — | — | — | — | — |
| carrier-udp-block-auto | adaptive | upstream-tun | 3 | 3.73 [3.69, 3.73] | 97.03 [96.09, 97.12] | 40.45 [40.45, 40.49] | 40.50 [40.50, 40.55] | 40.61 [40.59, 40.64] |
| jitter-20-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.53 [148.51, 148.54] | 155.31 [155.24, 155.43] | 157.45 [157.36, 157.70] |
| jitter-20-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 148.32 [148.14, 148.61] | 155.22 [155.06, 155.50] | 157.36 [157.12, 157.68] |
| jitter-40-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.80 [222.77, 223.24] | 232.66 [232.60, 233.12] | 235.90 [235.61, 236.16] |
| jitter-40-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 222.83 [222.48, 223.43] | 232.53 [232.44, 233.04] | 235.80 [235.42, 236.03] |
| loss-00-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.51 [120.51, 120.52] | 120.71 [120.70, 120.73] | 121.46 [121.45, 121.69] |
| loss-00-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.42 [120.42, 120.44] | 120.46 [120.46, 120.48] | 120.57 [120.55, 120.64] |
| loss-00-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.52 [120.51, 120.53] | 120.75 [120.71, 120.88] | 121.55 [121.09, 122.38] |
| loss-00-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.43 [120.42, 120.43] | 120.48 [120.46, 120.51] | 120.58 [120.54, 120.66] |
| loss-01-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.54 [120.52, 120.55] | 129.69 [128.13, 129.69] | 134.84 [132.81, 144.48] |
| loss-01-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.43 [120.43, 120.45] | 127.63 [127.59, 129.50] | 133.61 [133.55, 146.03] |
| loss-01-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.53 [120.52, 120.54] | 129.61 [128.14, 129.69] | 134.75 [132.72, 135.15] |
| loss-01-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.43 [120.43, 120.43] | 128.23 [127.68, 128.99] | 134.57 [133.61, 145.26] |
| loss-05-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.18 [121.88, 122.19] | 134.03 [133.33, 135.90] | 138.04 [135.75, 160.71] |
| loss-05-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 120.64 [120.64, 122.65] | 133.85 [133.75, 159.21] | 157.55 [155.39, 245.93] |
| loss-05-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 122.31 [121.85, 122.36] | 133.94 [133.77, 134.37] | 140.10 [137.78, 150.25] |
| loss-05-fec | fec | upstream-tun | 3 | 9.60 [9.59, 9.60] | 99.98 [99.92, 100.00] | 120.99 [120.79, 121.00] | 134.74 [134.18, 134.92] | 159.76 [159.28, 160.50] |
| loss-10-adaptive | adaptive | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 127.42 [125.93, 127.78] | 139.26 [135.88, 140.64] | 147.10 [142.75, 150.96] |
| loss-10-adaptive | adaptive | upstream-tun | 3 | 9.60 [9.59, 9.60] | 100.00 [99.94, 100.00] | 124.82 [124.66, 125.18] | 142.82 [134.89, 152.79] | 163.55 [156.61, 167.78] |
| loss-10-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 127.33 [127.08, 127.78] | 139.90 [137.98, 140.33] | 144.67 [143.75, 145.64] |
| loss-10-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 124.59 [124.37, 126.97] | 136.03 [134.68, 175.13] | 162.58 [148.27, 277.23] |
| loss-20-adaptive | adaptive | our-tun | 3 | 9.60 [9.58, 9.60] | 100.00 [99.76, 100.00] | 128.43 [128.36, 128.50] | 136.43 [136.35, 136.54] | 144.48 [139.92, 166.51] |
| loss-20-adaptive | adaptive | upstream-tun | 3 | 9.56 [7.01, 9.60] | 99.56 [73.06, 100.00] | 128.93 [127.61, 131.61] | 190.18 [135.73, 284.39] | 314.56 [148.64, 527.46] |
| loss-20-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 128.99 [128.30, 130.55] | 137.33 [135.98, 139.41] | 139.31 [137.68, 141.32] |
| loss-20-fec | fec | upstream-tun | 3 | 9.59 [9.56, 9.60] | 99.86 [99.58, 100.00] | 128.15 [127.75, 128.53] | 156.26 [136.79, 162.14] | 254.93 [197.15, 271.33] |
| proxy-tcp-fec | fec | our-tun | 0 | — | — | — | — | — |
| proxy-tcp-fec | fec | upstream-tun | 0 | — | — | — | — | — |
| proxy-udp-fec | fec | our-tun | 0 | — | — | — | — | — |
| proxy-udp-fec | fec | upstream-tun | 0 | — | — | — | — | — |
| recovery-blackout-1s-adaptive | adaptive | our-tun | 3 | 4.39 [4.39, 4.40] | 91.50 [91.48, 91.58] | 40.54 [40.53, 40.56] | 40.74 [40.68, 40.76] | 46.85 [45.92, 54.77] |
| recovery-blackout-1s-adaptive | adaptive | upstream-tun | 3 | 4.40 [4.40, 4.40] | 91.65 [91.63, 91.67] | 40.44 [40.42, 40.45] | 40.51 [40.47, 40.54] | 45.82 [41.85, 45.89] |
| recovery-blackout-1s-fec | fec | our-tun | 3 | 4.39 [4.39, 4.39] | 91.47 [91.37, 91.50] | 40.53 [40.52, 40.55] | 40.73 [40.68, 40.75] | 45.38 [44.71, 47.32] |
| recovery-blackout-1s-fec | fec | upstream-tun | 3 | 4.40 [4.39, 4.40] | 91.67 [91.38, 91.67] | 40.43 [40.43, 40.44] | 40.48 [40.48, 40.50] | 44.52 [40.73, 45.93] |
| recovery-blackout-3s-fec | fec | our-tun | 3 | 3.77 [3.77, 3.77] | 78.47 [78.46, 78.50] | 40.51 [40.51, 40.56] | 40.82 [40.69, 40.85] | 47.60 [46.43, 48.08] |
| recovery-blackout-3s-fec | fec | upstream-tun | 3 | 3.77 [3.77, 3.77] | 78.51 [78.50, 78.56] | 40.42 [40.42, 40.45] | 40.50 [40.49, 40.51] | 41.91 [41.87, 45.84] |
| reorder-25-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.83 [44.81, 44.84] | 48.32 [48.26, 48.34] | 49.51 [49.37, 49.55] |
| reorder-25-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 44.86 [44.78, 44.87] | 48.18 [48.04, 48.22] | 49.23 [49.16, 49.28] |
| rtt-100-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.52 [100.51, 100.53] | 100.72 [100.71, 101.19] | 101.45 [101.30, 102.28] |
| rtt-100-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 100.43 [100.42, 100.44] | 100.48 [100.47, 100.49] | 100.60 [100.58, 100.66] |
| rtt-20-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.52 [20.51, 20.53] | 20.70 [20.69, 20.77] | 21.49 [20.94, 21.95] |
| rtt-20-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 20.42 [20.42, 20.43] | 20.46 [20.46, 20.51] | 20.55 [20.55, 20.70] |
| rtt-200-fec | fec | our-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.52 [200.52, 200.53] | 200.73 [200.70, 200.75] | 201.45 [201.22, 201.58] |
| rtt-200-fec | fec | upstream-tun | 3 | 9.60 [9.60, 9.60] | 100.00 [100.00, 100.00] | 200.43 [200.42, 200.44] | 200.47 [200.46, 200.48] | 200.56 [200.55, 200.57] |
| throughput-clean-adaptive | adaptive | our-tun | 3 | 194.98 [189.56, 196.78] | 100.00 [100.00, 100.00] | 11.00 [10.88, 11.19] | 22.41 [21.41, 26.24] | 37.14 [34.23, 37.62] |
| throughput-clean-adaptive | adaptive | upstream-tun | 3 | 346.43 [335.31, 357.38] | 100.00 [100.00, 100.00] | 6.18 [5.93, 6.38] | 9.21 [8.91, 9.83] | 10.74 [10.28, 11.66] |
| throughput-clean-base | base | our-tun | 3 | 233.97 [226.62, 241.41] | 100.00 [100.00, 100.00] | 9.12 [8.85, 9.30] | 16.50 [15.60, 19.02] | 28.05 [26.13, 32.16] |
| throughput-clean-base | base | upstream-tun | 3 | 400.05 [377.64, 403.12] | 100.00 [100.00, 100.00] | 5.05 [4.98, 5.37] | 7.65 [7.51, 8.45] | 9.10 [8.75, 10.41] |
| throughput-clean-fec | fec | our-tun | 3 | 195.70 [182.53, 197.80] | 100.00 [100.00, 100.00] | 10.83 [10.58, 11.43] | 24.14 [19.65, 28.11] | 39.42 [37.82, 39.74] |
| throughput-clean-fec | fec | upstream-tun | 3 | 349.81 [321.59, 361.97] | 100.00 [100.00, 100.00] | 5.96 [5.88, 6.59] | 9.37 [8.82, 10.48] | 11.51 [10.44, 12.66] |

## Tunnel CPU efficiency and fault recovery

Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time (1.00 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined).

| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |
|---|---|---:|---:|---:|---:|---:|---:|
| carrier-udp-block-auto | upstream-tun | 3 | 2.590 [2.550, 2.970] | 10.0 [9.8, 11.4] | 224076.9 [220813.0, 259704.4] | 833.3 [821.5, 1080.7] | — |
| jitter-20-fec | our-tun | 3 | 4.250 [4.200, 4.370] | 70.8 [70.0, 72.8] | 618951.1 [611669.3, 636427.4] | — | — |
| jitter-20-fec | upstream-tun | 3 | 1.380 [1.320, 1.430] | 23.0 [22.0, 23.8] | 200977.1 [192238.9, 208258.8] | — | — |
| jitter-40-fec | our-tun | 3 | 4.290 [4.250, 4.390] | 71.5 [70.8, 73.2] | 624776.5 [618951.1, 639340.1] | — | — |
| jitter-40-fec | upstream-tun | 3 | 1.390 [1.340, 1.490] | 23.2 [22.3, 24.8] | 202433.4 [195151.6, 216997.0] | — | — |
| loss-00-adaptive | our-tun | 3 | 5.940 [5.820, 6.000] | 74.2 [72.7, 75.0] | 648806.4 [635699.2, 655360.0] | — | — |
| loss-00-adaptive | upstream-tun | 3 | 1.760 [1.760, 1.840] | 22.0 [22.0, 23.0] | 192238.9 [192238.9, 200977.1] | — | — |
| loss-00-fec | our-tun | 3 | 6.050 [5.970, 6.750] | 75.6 [74.6, 84.4] | 660821.3 [652083.2, 737280.0] | — | — |
| loss-00-fec | upstream-tun | 3 | 1.900 [1.770, 1.940] | 23.7 [22.1, 24.2] | 207530.7 [193331.2, 211899.7] | — | — |
| loss-01-adaptive | our-tun | 3 | 5.880 [5.710, 6.120] | 73.5 [71.4, 76.5] | 642252.8 [623684.3, 668467.2] | — | — |
| loss-01-adaptive | upstream-tun | 3 | 1.990 [1.860, 2.040] | 24.9 [23.2, 25.5] | 217361.1 [203161.6, 222822.4] | — | — |
| loss-01-fec | our-tun | 3 | 5.850 [5.780, 5.930] | 73.1 [72.2, 74.1] | 638976.0 [631330.1, 647714.1] | — | — |
| loss-01-fec | upstream-tun | 3 | 1.940 [1.890, 1.960] | 24.2 [23.6, 24.5] | 211899.7 [206438.4, 214084.3] | — | — |
| loss-05-adaptive | our-tun | 3 | 5.400 [5.380, 6.250] | 67.5 [67.2, 78.1] | 589824.0 [587639.5, 682666.7] | — | — |
| loss-05-adaptive | upstream-tun | 3 | 2.180 [1.920, 2.200] | 27.2 [24.0, 27.5] | 238114.1 [209715.2, 240298.7] | — | — |
| loss-05-fec | our-tun | 3 | 5.460 [5.280, 5.550] | 68.2 [66.0, 69.4] | 596377.6 [576716.8, 606208.0] | — | — |
| loss-05-fec | upstream-tun | 3 | 2.060 [1.930, 2.150] | 25.7 [24.1, 26.9] | 225006.9 [210860.2, 235013.6] | — | — |
| loss-10-adaptive | our-tun | 3 | 5.110 [4.950, 5.760] | 63.9 [61.9, 72.0] | 558148.3 [540672.0, 629145.6] | — | — |
| loss-10-adaptive | upstream-tun | 3 | 2.200 [2.130, 2.300] | 27.5 [26.6, 28.7] | 240298.7 [232798.3, 251221.3] | — | — |
| loss-10-fec | our-tun | 3 | 5.020 [4.750, 5.040] | 62.7 [59.4, 63.0] | 548317.9 [518826.7, 550502.4] | — | — |
| loss-10-fec | upstream-tun | 3 | 2.240 [2.200, 2.270] | 28.0 [27.5, 28.4] | 244667.7 [240298.7, 247944.5] | — | — |
| loss-20-adaptive | our-tun | 3 | 4.680 [4.620, 4.930] | 58.5 [57.7, 61.6] | 511180.8 [505828.5, 538487.5] | — | — |
| loss-20-adaptive | upstream-tun | 3 | 2.290 [1.940, 2.400] | 28.6 [24.2, 30.0] | 263295.9 [250129.1, 290025.3] | — | — |
| loss-20-fec | our-tun | 3 | 4.630 [4.460, 5.140] | 57.9 [55.7, 64.2] | 505719.5 [487150.9, 561425.1] | — | — |
| loss-20-fec | upstream-tun | 3 | 2.430 [2.420, 2.450] | 30.4 [30.2, 30.6] | 265786.3 [265456.7, 267605.3] | — | — |
| recovery-blackout-1s-adaptive | our-tun | 3 | 4.600 [4.580, 4.710] | 38.3 [38.2, 39.2] | 732156.9 [728310.3, 749801.6] | 136.6 [131.0, 139.7] | — |
| recovery-blackout-1s-adaptive | upstream-tun | 3 | 1.710 [1.520, 1.740] | 14.2 [12.7, 14.5] | 271676.5 [241578.1, 276493.0] | 121.9 [121.6, 122.9] | — |
| recovery-blackout-1s-fec | our-tun | 3 | 5.030 [4.300, 5.300] | 41.9 [35.8, 44.2] | 801766.0 [684407.5, 843879.5] | 141.1 [135.5, 142.4] | — |
| recovery-blackout-1s-fec | upstream-tun | 3 | 1.590 [1.560, 1.630] | 13.2 [13.0, 13.6] | 253394.7 [247845.2, 258966.5] | 122.2 [122.0, 123.7] | — |
| recovery-blackout-3s-fec | our-tun | 3 | 4.650 [4.560, 5.750] | 33.2 [32.6, 41.1] | 739710.9 [725129.9, 914862.8] | 135.4 [131.8, 137.8] | — |
| recovery-blackout-3s-fec | upstream-tun | 3 | 1.640 [1.630, 1.780] | 11.7 [11.6, 12.7] | 260602.6 [259202.1, 283003.6] | 122.3 [121.5, 122.4] | — |
| reorder-25-fec | our-tun | 3 | 4.840 [4.500, 5.380] | 80.7 [75.0, 89.7] | 704876.1 [655360.0, 783519.3] | — | — |
| reorder-25-fec | upstream-tun | 3 | 1.460 [1.440, 1.590] | 24.3 [24.0, 26.5] | 212627.9 [209715.2, 231560.5] | — | — |
| rtt-100-fec | our-tun | 3 | 4.800 [4.640, 5.230] | 80.0 [77.3, 87.2] | 699050.7 [675749.0, 761674.0] | — | — |
| rtt-100-fec | upstream-tun | 3 | 1.420 [1.370, 1.450] | 23.7 [22.8, 24.2] | 206802.5 [199520.7, 211171.6] | — | — |
| rtt-20-fec | our-tun | 3 | 4.540 [4.490, 4.790] | 75.7 [74.8, 79.8] | 661185.4 [653903.6, 697594.3] | — | — |
| rtt-20-fec | upstream-tun | 3 | 1.320 [1.310, 1.420] | 22.0 [21.8, 23.7] | 192238.9 [190782.6, 206802.5] | — | — |
| rtt-200-fec | our-tun | 3 | 5.360 [4.840, 5.370] | 89.3 [80.7, 89.5] | 780606.6 [704876.1, 782062.9] | — | — |
| rtt-200-fec | upstream-tun | 3 | 1.340 [1.340, 1.400] | 22.3 [22.3, 23.3] | 195151.6 [195151.6, 203889.8] | — | — |
| throughput-clean-adaptive | our-tun | 3 | 21.430 [21.340, 21.510] | 267.9 [266.7, 268.9] | 115669.6 [113714.8, 118541.9] | — | — |
| throughput-clean-adaptive | upstream-tun | 3 | 19.380 [18.790, 19.570] | 242.2 [234.9, 244.6] | 59226.1 [55130.5, 60595.9] | — | — |
| throughput-clean-base | our-tun | 3 | 21.260 [21.100, 21.330] | 265.7 [263.7, 266.6] | 95277.3 [91648.4, 98692.8] | — | — |
| throughput-clean-base | upstream-tun | 3 | 18.730 [18.200, 18.850] | 234.1 [227.5, 235.6] | 49093.3 [49032.0, 50535.3] | — | — |
| throughput-clean-fec | our-tun | 3 | 21.240 [20.860, 21.480] | 265.5 [260.7, 268.5] | 113849.1 [111762.9, 122014.8] | — | — |
| throughput-clean-fec | upstream-tun | 3 | 18.390 [18.150, 18.520] | 229.9 [226.9, 231.5] | 54404.4 [53647.5, 59961.0] | — | — |

## Noise-aware signals versus baseline

The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.

| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |
|---|---|---|---|---|---|
| jitter-20-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 200977.07 [192238.93, 208258.84] | 618951.11 [611669.33, 636427.38] | above_baseline_range / regression_signal |
| jitter-20-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| jitter-20-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-20-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-20-fec | our-tun vs upstream-tun | rtt_max_ms | 160.02 [159.70, 160.59] | 161.75 [160.58, 162.00] | overlapping_ranges / within_variance |
| jitter-20-fec | our-tun vs upstream-tun | rtt_p50_ms | 148.32 [148.14, 148.61] | 148.53 [148.51, 148.54] | overlapping_ranges / within_variance |
| jitter-20-fec | our-tun vs upstream-tun | rtt_p95_ms | 155.22 [155.06, 155.50] | 155.31 [155.24, 155.43] | overlapping_ranges / within_variance |
| jitter-20-fec | our-tun vs upstream-tun | rtt_p99_ms | 157.36 [157.12, 157.68] | 157.45 [157.36, 157.70] | overlapping_ranges / within_variance |
| jitter-20-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 23.00 [22.00, 23.83] | 70.83 [70.00, 72.83] | above_baseline_range / regression_signal |
| jitter-40-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 202433.42 [195151.64, 216996.98] | 624776.53 [618951.11, 639340.09] | above_baseline_range / regression_signal |
| jitter-40-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | rtt_max_ms | 240.04 [239.17, 240.40] | 240.33 [239.61, 240.82] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | rtt_p50_ms | 222.83 [222.48, 223.43] | 222.80 [222.77, 223.24] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | rtt_p95_ms | 232.53 [232.44, 233.04] | 232.66 [232.60, 233.12] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | rtt_p99_ms | 235.80 [235.42, 236.03] | 235.90 [235.61, 236.16] | overlapping_ranges / within_variance |
| jitter-40-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 23.17 [22.33, 24.83] | 71.50 [70.83, 73.17] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 192238.93 [192238.93, 200977.07] | 648806.40 [635699.20, 655360.00] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_max_ms | 122.01 [121.48, 122.08] | 128.99 [126.99, 129.15] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.42 [120.42, 120.44] | 120.51 [120.51, 120.52] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 120.46 [120.46, 120.48] | 120.71 [120.70, 120.73] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 120.57 [120.55, 120.64] | 121.46 [121.45, 121.69] | above_baseline_range / regression_signal |
| loss-00-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 22.00 [22.00, 23.00] | 74.25 [72.75, 75.00] | above_baseline_range / regression_signal |
| loss-00-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 207530.67 [193331.20, 211899.73] | 660821.33 [652083.20, 737280.00] | above_baseline_range / regression_signal |
| loss-00-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-00-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-00-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-00-fec | our-tun vs upstream-tun | rtt_max_ms | 122.30 [121.78, 123.31] | 128.31 [127.59, 130.04] | above_baseline_range / regression_signal |
| loss-00-fec | our-tun vs upstream-tun | rtt_p50_ms | 120.43 [120.42, 120.43] | 120.52 [120.51, 120.53] | above_baseline_range / regression_signal |
| loss-00-fec | our-tun vs upstream-tun | rtt_p95_ms | 120.48 [120.46, 120.51] | 120.75 [120.71, 120.88] | above_baseline_range / regression_signal |
| loss-00-fec | our-tun vs upstream-tun | rtt_p99_ms | 120.58 [120.54, 120.66] | 121.55 [121.09, 122.38] | above_baseline_range / regression_signal |
| loss-00-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 23.75 [22.12, 24.25] | 75.62 [74.62, 84.37] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 217361.07 [203161.60, 222822.40] | 642252.80 [623684.27, 668467.20] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_max_ms | 252.93 [249.69, 257.05] | 278.07 [141.34, 282.53] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.43 [120.43, 120.45] | 120.54 [120.52, 120.55] | above_baseline_range / regression_signal |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 127.63 [127.59, 129.50] | 129.69 [128.13, 129.69] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 133.61 [133.55, 146.03] | 134.84 [132.81, 144.48] | overlapping_ranges / within_variance |
| loss-01-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 24.87 [23.25, 25.50] | 73.50 [71.37, 76.50] | above_baseline_range / regression_signal |
| loss-01-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 211899.73 [206438.40, 214084.27] | 638976.00 [631330.13, 647714.13] | above_baseline_range / regression_signal |
| loss-01-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-01-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-01-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-01-fec | our-tun vs upstream-tun | rtt_max_ms | 257.74 [250.13, 258.68] | 273.96 [136.59, 280.65] | overlapping_ranges / within_variance |
| loss-01-fec | our-tun vs upstream-tun | rtt_p50_ms | 120.43 [120.43, 120.43] | 120.53 [120.52, 120.54] | above_baseline_range / regression_signal |
| loss-01-fec | our-tun vs upstream-tun | rtt_p95_ms | 128.23 [127.68, 128.99] | 129.61 [128.14, 129.69] | overlapping_ranges / within_variance |
| loss-01-fec | our-tun vs upstream-tun | rtt_p99_ms | 134.57 [133.61, 145.26] | 134.75 [132.72, 135.15] | overlapping_ranges / within_variance |
| loss-01-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 24.25 [23.62, 24.50] | 73.12 [72.25, 74.12] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 238114.13 [209715.20, 240298.67] | 589824.00 [587639.47, 682666.67] | above_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| loss-05-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_max_ms | 271.91 [260.10, 522.44] | 281.07 [138.19, 285.73] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 120.64 [120.64, 122.65] | 122.18 [121.88, 122.19] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 133.85 [133.75, 159.21] | 134.03 [133.33, 135.90] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 157.55 [155.39, 245.93] | 138.04 [135.75, 160.71] | overlapping_ranges / within_variance |
| loss-05-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 27.25 [24.00, 27.50] | 67.50 [67.25, 78.12] | above_baseline_range / regression_signal |
| loss-05-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 225006.93 [210860.18, 235013.59] | 596377.60 [576716.80, 606208.00] | above_baseline_range / regression_signal |
| loss-05-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.59, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-05-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-05-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-05-fec | our-tun vs upstream-tun | rtt_max_ms | 515.99 [284.50, 521.72] | 281.67 [176.33, 297.38] | overlapping_ranges / within_variance |
| loss-05-fec | our-tun vs upstream-tun | rtt_p50_ms | 120.99 [120.79, 121.00] | 122.31 [121.85, 122.36] | above_baseline_range / regression_signal |
| loss-05-fec | our-tun vs upstream-tun | rtt_p95_ms | 134.74 [134.18, 134.92] | 133.94 [133.77, 134.37] | overlapping_ranges / within_variance |
| loss-05-fec | our-tun vs upstream-tun | rtt_p99_ms | 159.76 [159.28, 160.50] | 140.10 [137.78, 150.25] | below_baseline_range / improvement_signal |
| loss-05-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 25.75 [24.12, 26.87] | 68.25 [66.00, 69.37] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 240298.67 [232798.30, 251221.33] | 558148.27 [540672.00, 629145.60] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.59, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_max_ms | 385.76 [267.42, 527.56] | 282.36 [154.58, 287.21] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 124.82 [124.66, 125.18] | 127.42 [125.93, 127.78] | above_baseline_range / regression_signal |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 142.82 [134.89, 152.79] | 139.26 [135.88, 140.64] | overlapping_ranges / within_variance |
| loss-10-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 163.55 [156.61, 167.78] | 147.10 [142.75, 150.96] | below_baseline_range / improvement_signal |
| loss-10-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 27.50 [26.62, 28.75] | 63.87 [61.87, 72.00] | above_baseline_range / regression_signal |
| loss-10-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 244667.73 [240298.67, 247944.53] | 548317.87 [518826.67, 550502.40] | above_baseline_range / regression_signal |
| loss-10-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-10-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-10-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-10-fec | our-tun vs upstream-tun | rtt_max_ms | 279.69 [258.73, 553.39] | 281.52 [276.00, 290.22] | overlapping_ranges / within_variance |
| loss-10-fec | our-tun vs upstream-tun | rtt_p50_ms | 124.59 [124.37, 126.97] | 127.33 [127.08, 127.78] | above_baseline_range / regression_signal |
| loss-10-fec | our-tun vs upstream-tun | rtt_p95_ms | 136.03 [134.68, 175.13] | 139.90 [137.98, 140.33] | overlapping_ranges / within_variance |
| loss-10-fec | our-tun vs upstream-tun | rtt_p99_ms | 162.58 [148.27, 277.23] | 144.67 [143.75, 145.64] | below_baseline_range / improvement_signal |
| loss-10-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 28.00 [27.50, 28.37] | 62.75 [59.37, 63.00] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 263295.92 [250129.07, 290025.30] | 511180.80 [505828.54, 538487.47] | above_baseline_range / regression_signal |
| loss-20-adaptive | our-tun vs upstream-tun | delivered_mbps | 9.56 [7.01, 9.60] | 9.60 [9.58, 9.60] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [0.73, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_max_ms | 660.14 [274.05, 913.79] | 277.92 [228.49, 470.91] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 128.93 [127.61, 131.61] | 128.43 [128.36, 128.50] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 190.18 [135.73, 284.39] | 136.43 [136.35, 136.54] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 314.56 [148.64, 527.46] | 144.48 [139.92, 166.51] | overlapping_ranges / within_variance |
| loss-20-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 28.62 [24.25, 30.00] | 58.50 [57.75, 61.62] | above_baseline_range / regression_signal |
| loss-20-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 265786.26 [265456.72, 267605.33] | 505719.47 [487150.93, 561425.07] | above_baseline_range / regression_signal |
| loss-20-fec | our-tun vs upstream-tun | delivered_mbps | 9.59 [9.56, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| loss-20-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| loss-20-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| loss-20-fec | our-tun vs upstream-tun | rtt_max_ms | 528.52 [521.09, 667.69] | 149.96 [145.54, 173.70] | below_baseline_range / improvement_signal |
| loss-20-fec | our-tun vs upstream-tun | rtt_p50_ms | 128.15 [127.75, 128.53] | 128.99 [128.30, 130.55] | overlapping_ranges / within_variance |
| loss-20-fec | our-tun vs upstream-tun | rtt_p95_ms | 156.26 [136.79, 162.14] | 137.33 [135.98, 139.41] | overlapping_ranges / within_variance |
| loss-20-fec | our-tun vs upstream-tun | rtt_p99_ms | 254.93 [197.15, 271.33] | 139.31 [137.68, 141.32] | below_baseline_range / improvement_signal |
| loss-20-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 30.37 [30.25, 30.62] | 57.87 [55.75, 64.25] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 271676.51 [241578.08, 276493.04] | 732156.89 [728310.29, 749801.57] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.40, 4.40] | 4.39 [4.39, 4.40] | below_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.92, 0.92] | 0.92 [0.91, 0.92] | below_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | echoes_after_fault | 3738.00 [3737.00, 3740.00] | 3736.00 [3734.00, 3737.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | recovery_ms | 121.92 [121.63, 122.87] | 136.55 [130.96, 139.70] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_max_ms | 153.83 [149.74, 155.73] | 155.29 [152.58, 162.72] | overlapping_ranges / within_variance |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 40.44 [40.42, 40.45] | 40.54 [40.53, 40.56] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 40.51 [40.47, 40.54] | 40.74 [40.68, 40.76] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 45.82 [41.85, 45.89] | 46.85 [45.92, 54.77] | above_baseline_range / regression_signal |
| recovery-blackout-1s-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 14.25 [12.67, 14.50] | 38.33 [38.17, 39.25] | above_baseline_range / regression_signal |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 253394.71 [247845.24, 258966.50] | 801765.97 [684407.53, 843879.49] | above_baseline_range / regression_signal |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | delivered_mbps | 4.40 [4.39, 4.40] | 4.39 [4.39, 4.39] | overlapping_ranges / within_variance |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | delivery_ratio | 0.92 [0.91, 0.92] | 0.91 [0.91, 0.92] | overlapping_ranges / within_variance |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | echoes_after_fault | 3738.00 [3737.00, 3738.00] | 3739.00 [3737.00, 3739.00] | overlapping_ranges / within_variance |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | recovery_ms | 122.20 [122.04, 123.72] | 141.08 [135.47, 142.42] | above_baseline_range / regression_signal |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | rtt_max_ms | 154.46 [121.54, 155.85] | 146.74 [142.96, 156.53] | overlapping_ranges / within_variance |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | rtt_p50_ms | 40.43 [40.43, 40.44] | 40.53 [40.52, 40.55] | above_baseline_range / regression_signal |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | rtt_p95_ms | 40.48 [40.48, 40.50] | 40.73 [40.68, 40.75] | above_baseline_range / regression_signal |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | rtt_p99_ms | 44.52 [40.73, 45.93] | 45.38 [44.71, 47.32] | overlapping_ranges / within_variance |
| recovery-blackout-1s-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 13.25 [13.00, 13.58] | 41.92 [35.83, 44.17] | above_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 260602.63 [259202.14, 283003.59] | 739710.90 [725129.90, 914862.83] | above_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | delivered_mbps | 3.77 [3.77, 3.77] | 3.77 [3.77, 3.77] | below_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | delivery_ratio | 0.79 [0.79, 0.79] | 0.78 [0.78, 0.79] | overlapping_ranges / within_variance |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | echoes_after_fault | 3737.00 [3735.00, 3738.00] | 3738.00 [3737.00, 3739.00] | overlapping_ranges / within_variance |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | recovery_ms | 122.34 [121.46, 122.41] | 135.42 [131.80, 137.82] | above_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | rtt_max_ms | 149.80 [145.85, 153.77] | 155.06 [152.44, 155.51] | overlapping_ranges / within_variance |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | rtt_p50_ms | 40.42 [40.42, 40.45] | 40.51 [40.51, 40.56] | above_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | rtt_p95_ms | 40.50 [40.49, 40.51] | 40.82 [40.69, 40.85] | above_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | rtt_p99_ms | 41.91 [41.87, 45.84] | 47.60 [46.43, 48.08] | above_baseline_range / regression_signal |
| recovery-blackout-3s-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 11.71 [11.64, 12.71] | 33.21 [32.57, 41.07] | above_baseline_range / regression_signal |
| reorder-25-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 212627.91 [209715.20, 231560.53] | 704876.09 [655360.00, 783519.29] | above_baseline_range / regression_signal |
| reorder-25-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| reorder-25-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| reorder-25-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| reorder-25-fec | our-tun vs upstream-tun | rtt_max_ms | 50.39 [50.28, 50.41] | 54.31 [52.96, 55.56] | above_baseline_range / regression_signal |
| reorder-25-fec | our-tun vs upstream-tun | rtt_p50_ms | 44.86 [44.78, 44.87] | 44.83 [44.81, 44.84] | overlapping_ranges / within_variance |
| reorder-25-fec | our-tun vs upstream-tun | rtt_p95_ms | 48.18 [48.04, 48.22] | 48.32 [48.26, 48.34] | above_baseline_range / regression_signal |
| reorder-25-fec | our-tun vs upstream-tun | rtt_p99_ms | 49.23 [49.16, 49.28] | 49.51 [49.37, 49.55] | above_baseline_range / regression_signal |
| reorder-25-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 24.33 [24.00, 26.50] | 80.67 [75.00, 89.67] | above_baseline_range / regression_signal |
| rtt-100-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 206802.49 [199520.71, 211171.56] | 699050.67 [675748.98, 761673.96] | above_baseline_range / regression_signal |
| rtt-100-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | overlapping_ranges / within_variance |
| rtt-100-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-100-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-100-fec | our-tun vs upstream-tun | rtt_max_ms | 102.05 [101.51, 102.14] | 108.02 [107.18, 108.55] | above_baseline_range / regression_signal |
| rtt-100-fec | our-tun vs upstream-tun | rtt_p50_ms | 100.43 [100.42, 100.44] | 100.52 [100.51, 100.53] | above_baseline_range / regression_signal |
| rtt-100-fec | our-tun vs upstream-tun | rtt_p95_ms | 100.48 [100.47, 100.49] | 100.72 [100.71, 101.19] | above_baseline_range / regression_signal |
| rtt-100-fec | our-tun vs upstream-tun | rtt_p99_ms | 100.60 [100.58, 100.66] | 101.45 [101.30, 102.28] | above_baseline_range / regression_signal |
| rtt-100-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 23.67 [22.83, 24.17] | 80.00 [77.33, 87.17] | above_baseline_range / regression_signal |
| rtt-20-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 192238.93 [190782.58, 206802.49] | 661185.42 [653903.64, 697594.31] | above_baseline_range / regression_signal |
| rtt-20-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | above_baseline_range / improvement_signal |
| rtt-20-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-20-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-20-fec | our-tun vs upstream-tun | rtt_max_ms | 21.59 [21.39, 23.12] | 28.25 [28.06, 29.07] | above_baseline_range / regression_signal |
| rtt-20-fec | our-tun vs upstream-tun | rtt_p50_ms | 20.42 [20.42, 20.43] | 20.52 [20.51, 20.53] | above_baseline_range / regression_signal |
| rtt-20-fec | our-tun vs upstream-tun | rtt_p95_ms | 20.46 [20.46, 20.51] | 20.70 [20.69, 20.77] | above_baseline_range / regression_signal |
| rtt-20-fec | our-tun vs upstream-tun | rtt_p99_ms | 20.55 [20.55, 20.70] | 21.49 [20.94, 21.95] | above_baseline_range / regression_signal |
| rtt-20-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 22.00 [21.83, 23.67] | 75.67 [74.83, 79.83] | above_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 195151.64 [195151.64, 203889.78] | 780606.58 [704876.09, 782062.93] | above_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | delivered_mbps | 9.60 [9.60, 9.60] | 9.60 [9.60, 9.60] | below_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| rtt-200-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| rtt-200-fec | our-tun vs upstream-tun | rtt_max_ms | 201.09 [200.93, 201.40] | 208.07 [208.07, 209.25] | above_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | rtt_p50_ms | 200.43 [200.42, 200.44] | 200.52 [200.52, 200.53] | above_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | rtt_p95_ms | 200.47 [200.46, 200.48] | 200.73 [200.70, 200.75] | above_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | rtt_p99_ms | 200.56 [200.55, 200.57] | 201.45 [201.22, 201.58] | above_baseline_range / regression_signal |
| rtt-200-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 22.33 [22.33, 23.33] | 89.33 [80.67, 89.50] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 59226.09 [55130.46, 60595.93] | 115669.56 [113714.78, 118541.85] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivered_mbps | 346.43 [335.31, 357.38] | 194.98 [189.56, 196.78] | below_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_max_ms | 15.67 [13.45, 16.75] | 65.10 [57.95, 66.00] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p50_ms | 6.18 [5.93, 6.38] | 11.00 [10.88, 11.19] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p95_ms | 9.21 [8.91, 9.83] | 22.41 [21.41, 26.24] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | rtt_p99_ms | 10.74 [10.28, 11.66] | 37.14 [34.23, 37.62] | above_baseline_range / regression_signal |
| throughput-clean-adaptive | our-tun vs upstream-tun | tunnel_cpu_pct | 242.22 [234.87, 244.59] | 267.87 [266.75, 268.86] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 49093.29 [49032.04, 50535.28] | 95277.34 [91648.41, 98692.84] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivered_mbps | 400.05 [377.64, 403.12] | 233.97 [226.62, 241.41] | below_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-base | our-tun vs upstream-tun | rtt_max_ms | 15.10 [11.31, 18.45] | 60.39 [50.36, 70.01] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p50_ms | 5.05 [4.98, 5.37] | 9.12 [8.85, 9.30] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p95_ms | 7.65 [7.51, 8.45] | 16.50 [15.60, 19.02] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | rtt_p99_ms | 9.10 [8.75, 10.41] | 28.05 [26.13, 32.16] | above_baseline_range / regression_signal |
| throughput-clean-base | our-tun vs upstream-tun | tunnel_cpu_pct | 234.12 [227.50, 235.62] | 265.74 [263.75, 266.62] | above_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | cpu_us_per_mib_delivered | 54404.45 [53647.45, 59961.00] | 113849.14 [111762.90, 122014.81] | above_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | delivered_mbps | 349.81 [321.59, 361.97] | 195.70 [182.53, 197.80] | below_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | delivery_ratio | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | overlapping_ranges / within_variance |
| throughput-clean-fec | our-tun vs upstream-tun | duplicates | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | overlapping_ranges / within_variance |
| throughput-clean-fec | our-tun vs upstream-tun | rtt_max_ms | 18.53 [16.78, 20.50] | 59.71 [58.77, 71.25] | above_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | rtt_p50_ms | 5.96 [5.88, 6.59] | 10.83 [10.58, 11.43] | above_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | rtt_p95_ms | 9.37 [8.82, 10.48] | 24.14 [19.65, 28.11] | above_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | rtt_p99_ms | 11.51 [10.44, 12.66] | 39.42 [37.82, 39.74] | above_baseline_range / regression_signal |
| throughput-clean-fec | our-tun vs upstream-tun | tunnel_cpu_pct | 229.87 [226.87, 231.49] | 265.50 [260.74, 268.46] | above_baseline_range / regression_signal |

## Notes

- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.
- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.
- Skipped cases are capability gaps or unmet host requirements, never scored as zero.
