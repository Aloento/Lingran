# C1 implementation notes — round-2 review fixes and frozen clarifications

Status: NON-GATE preparation only. C1 has NOT been run; no gate claim is made; A1 was not contacted. This note records changes made in response to the independent round-2 review and the lead's frozen interpretation (2026-12-30). The accepted design and gate thresholds are unchanged; this file is implementation/interpretation notes, not a design amendment or gate approval. **Lingran migration note (2026-12-31):** pre-rename candidate/archive/binary hashes and pilot evidence mentioned below (for example `650bcc98`) are **HISTORICAL / VOID** for the current Lingran freeze on main `a882e873`; official upstream `tsubasa-tun`/`yamabiko` references are retained only for upstream comparison.

**Orchestration review-fix note (2027-01-01):** independent review of the orchestration migration (`tmp/v1.0.0-run/reports/lingran-anti-detect-c1-orch-independent-review-20270101.md`) found B1 (capture treated stopped peer status as readiness and failed after successful sessions without a failure summary) and B2 (namespace peer target probes ran on the host), plus A3 smoke cleanup gating and A1/A2 wording/caveat issues. Local branch `v1/agent/anti-detect-orch-fix` from main `d1c8dd63` fixes capture to save/check live peer readiness before stop, fail closed with a `final=false` capture summary on session/readiness/cleanup/window errors, run namespace target probes via `ip netns exec`, require explicit zero-error/zero-residual cleanup in smoke, and adds mocked regression tests. All `...prep-20261231/` hashes/packages are **HISTORICAL / VOID**; fresh `...prep-20270101/` assets, prep drafts and reports are generated from the fixed commit. H1–H6 remain UNBOUND; no approval, real Linux run, or C1 evidence exists.

## Lead-frozen interpretation (no threshold/gate change)

- **Per-session rate caps as implemented**: W2 aggregate 2 Mbit/s shared up+down; W3 shared 4 Mbit/s offered cap; W4 2 Mbit/s each direction = 4 Mbit/s total; W5 aggregate 4 Mbit/s shared by 8 concurrent flows; W6 shared 4 Mbit/s sequential. W1 is idle. W4 sends 29 s at 2 Mbit/s each way (7,250,000 bytes each direction) to fit the 30 s cap.
- **Feature window = each workload's declared observation duration**, not a blanket 30 s: W1 30 s, W2 120 s, W3 90 s, W4 30 s, W5 60 s, W6 90 s (W1..W6). W6 is never truncated at 30 s; its features include the full 90 s observation, including the 30 s idle and second 512 KiB resume.
- Mapping to code: `c1/common.py` frozen `WORKLOADS` table now has `feature_window_s` equal to the declared duration and `feature_window_us_for_workload`; `c1/campaign.py` passes the workload window for tunnel capture and `normal.observation_s` for normal capture to `extract_raw_file`; `c1/mechanics.py` applies the workload window to synthetic tunnel sessions. `c1/features.py` keeps a low-level 30 s default for direct callers, so callers must pass `window_us=feature_window_us_for_workload(workload_id)`; a unit test pins all six windows and checks that W6 includes post-30 s events.

## Round-2 review findings

### 1. Normal schedule execution order (contiguity and split transitions)

- Normal rounds are whole clusters split chronologically in three blocks: rounds 0..8 train, 9..11 calibration, 12..14 holdout at default 15 rounds (target counts 30,000/10,000/10,000).
- `make_normal_schedule` now builds rows per round, shuffles only within each round, and emits whole rounds in order 0..14. The executable row order therefore has one contiguous interval per round and exactly two split transitions (`train -> calibration -> holdout`) at defaults. `order_in_block` equals the global execution index.
- `c1/campaign.py` defines `execution_order(rows)` (sort by `(round, order_in_block)`); both `run_tunnel_campaign` and `run_normal_campaign` call it, so both preserve the round-block order even if an on-disk schedule list is reordered.
- Regression tests: `test_normal_execution_order_rounds_contiguous_two_split_transitions` (50,000-row ordered schedule: round intervals contiguous, order indices 0..N-1, exactly 2 split transitions, split sequence train/calibration/holdout) and `test_normal_splits_whole_round_clusters_no_leak` (whole-round clusters and per-profile counts).

### 2. Bootstrap replicate guard in adjudication

- `adjudicate_redteam` now requires `replicates >= 10000` (the frozen bootstrap count). With fewer than 10,000 replicates it raises `C1Error` by default before adjudicating.
- The Python-only explicit `allow_small_nongate=True` flag is an engineering/test escape hatch for tiny fixtures; it sets `bootstrap_replicates_sufficient=false`, adds a readiness failure, and can never support the gate clause. With `allow_small_nongate=True`, `gate_redteam_clause_supported` is false and status is `C1_NOT_PROVEN_BLOCKED` / `NOT_PROVEN_BLOCKED` (never AWAIT) even if replicate count is otherwise 10,000.
- Regression tests: `test_sub_10k_replicates_fail_closed_or_never_support_clause` (default raises at 10 replicates; explicit non-gate path returns blocked, not AWAIT, with readiness failure; full-minima fixture at 10,000 replicates is the only positive fixture support case in `test_full_minima_fixture_can_support_gate_clause_only_at_10k_replicates`).

### 3. Train-half minima verified per candidate/workload without leaking D

- Tunnel train rows remain anonymous in D/B: D has no candidate, workload, or map columns; B has none either.
- `c1/schedule.py` assigns exactly one CSPRNG anonymous train group per (candidate, workload) cell (12 cells at defaults). `c1/custody.py` records the mapping `group_id -> {candidate, workload}` as `train_group_map` inside the custodian-only sealed payload (alongside labels). `c1/cli.py` decrypts the full payload in memory and passes `train_group_map` to `evaluate` and `adjudicate`; the map is never written to D/B or logs.
- `gate_minima_failures(dev_rows, holdout_meta_by_sid, train_group_map)` now fails closed if the map is missing/invalid; requires exactly 12 anonymous train groups; requires exactly one mapped group per S2/U2 x W1-W6 cell; requires >=30 train sessions per cell (matching the 30 train/cell minimum); and rejects unbalanced counts across cells. At default targets each cell has 60 train sessions (360 total at minimum, 720 at target).
- Regression tests: `test_custodian_train_group_map_per_cell_and_hidden_from_dev` (12 groups, one per cell, map not exposed in D), `test_unbalanced_or_missing_train_group_map_rejected` (missing map fails; removing one train row gives `train S2/W1 n=29 < 30` and unbalanced failure; an extra mapped group for a cell is rejected).
- Truthful scope: this verifies the supplied custodian map against the D train rows and D-side normal/holdout counts. It is an attestation over custodian-supplied sealed data, not independent re-capture verification; a custodian who supplies a false map could miscertify provenance. Independent custodial audit of raw schedules/captures remains a gate procedural requirement.

## Status and limits

- No change to gate thresholds, workloads, primary comparator (S2 vs U2), secondary U1, or overall anti-detect verdict.
- Local tests are mechanics/regression only. The full-minima fixture with 10,000 replicates exercises the bootstrap/adjudication path on synthetic scores, not real tunnel captures (fast suite 32 tests: 30 pass + 2 slow skipped, ~93 s; slow suite with `C1_SLOW_TESTS=1`: 2 pass). Real LightGBM training, real tunnel captures, independent R1/R2, and the concurrent isolated normal/background gate orchestrator are not available/verified locally.
- C1 remains NOT RUN/BLOCKED; overall anti-detect remains SUPERIOR-ELIGIBLE / NOT PROVEN. No A1 contact.

## Generator v2 (2026-12-31, proposed for review; NON-GATE)

- Implemented on branch `v1/eval/anti-detect-c1-generator-v2` (parent `7a427072`), files `c1/common.py`, `c1/workloads.py`, `c1/normal.py`, `c1/campaign.py`, `tests/test_generator_v2.py`.
- Normal sessions use ONE shared bidirectional `SessionTokenBucket`: caps web 0.35, streaming 0.45, bulk 0.40, conferencing 0.25, api 0.40 Mbit/s (decimal Mbps -> bytes/s = Mbps*1e6/8), initial burst 8192 B, version `normal-shared-bucket-v2`. Tunnel W1-W6 limiter and all gates/thresholds/sample counts unchanged.
- 30 s local loopback smoke: all five profiles completed/integrity ok/errors=[]; sum of per-session counters at target 50k = 62.615 GB decimal (before tunnel sessions); measures generator pacing only, not routed capture. Bulk fixed (no timeouts). Tests include bucket deadline/direction/concurrency upper bound, cap validation, and short all-profile mechanics.
- Still no real captures, LightGBM, R1/R2, or concurrent namespace/background orchestrator. A1 H5 ARM64 work in this period is bounded non-gate loopback evidence only; no C1 capture or A1 gate claim.

## R2 section 2.4 routed ARM64 resource-only pilot (prepared, NOT RUN; NON-GATE)

- Added `c1/pilot.py` + `tests/test_pilot.py` on `v1/eval/anti-detect-c1-pilot` (base `13d70e23`). No full gate implementation, no capture, no A1 write beyond read-only checks.
- Exact pilot: 150 normal (30 x 5 profiles, 30 s) + 60 tunnel (S2/U2 x W1..W6 x 5); U1 off, no holdout. R2 §2.4 projection constants, predeclared approval/manifest hash binding, window bounds, host-load record and FAIL-CLOSED stops are implemented. Full frozen manifest/approval request/commands report is under `tmp/v1.0.0-run/runs/c1-pilot-routed-arm64-prep-20261231/`.
- Local unit tests cover counts, approval binding, zero-sigma envelope, pass/drop/huge/low-disk/host-anomaly projection outcomes, PCAP TCP/QUIC observations, tcpdump summary and U2 config; actual routed run requires root Linux arm64 A1 and separate lead approval.
- S2 pilot payload is a clean archive `650bcc98` linux-arm64 cross-publish from this Windows prep host with pinned libmsquic 2.6.5 (apphost hash matches A1 attempt4; managed DLL hashes differ from A1-native attempt4 build due build environment; manifest freezes exact pilot binaries and H5 parity evidence remains tied to its own A1-native build).

### Review-fix round (2026-12-31, still NOT RUN; NON-GATE)

- Independent review at commit `622ae5ef` / manifest `059303ca…` was NEEDS-CHANGES: Windows tar had stored all files mode 0666 (needed ELF entrypoints not executable); `verify_binary_entries` required execute on every listed DLL/lib; host-load monitor lacked concrete CPU/loadavg/PSI thresholds and ignored before/after anomalies; evaluator tar was CRLF; report wording and approval validation were loose; final-session window overrun was not checked.
- Fixed: deterministic payload repack (ELF 0755, non-ELF 0644, dirs 0755, no links); entrypoint-only exec verification plus group/world-write rejection on POSIX; fail-closed baseline/during/after host-load evaluator (PSI required, CPU busy >=85%, loadavg thresholds, swap decrease, bench-lab process, memory/disk reserve, after checks, stalled counters); approval timestamp/scope exactness; post-session and final-acceptance window checks; LF-normalized evaluator tar and corrected report wording; expanded tests (pilot suite 12 tests, POSIX mode test skipped on Windows local host but run by Linux verifier/reviewer).
- No capture, no A1 writes, no gate claim; manifest/approval request/freeze are regenerated with new hashes and require fresh lead approval.
- Bounded non-capture A1 unit-test attempt revealed `/usr/bin/python3` 3.14.4 lacks numpy and pip (prior manifest "stdlib only" was wrong). Added vendored official PyPI numpy 2.6.0 cp314 manylinux aarch64 wheel to payload `deps/` with SHA-256 pinned; offline extraction via stdlib zipfile to `<deploy_root>/python`; module inserts that path before importing `c1.features` and passes it to child Python processes. No pip/network or system changes on A1.

### Interim review fix (2026-12-31, still NOT RUN; NON-GATE)

- Reviewer caught `validate_approval` comparing `granted_at_utc > now` before `now = now or _now_dt()`, so production `run_pilot` (which omits `now`) would raise `TypeError` before preflight/output. Moved default-now initialization before the comparison; added regression `test_approval_default_now_and_production_run_pilot_call_path`, which validates without `now` and calls `run_pilot` through its real entry path until evaluator-file verification (C1Error) without creating output. Manifest/plan/request/freeze regenerated after this commit; no capture/A1 writes.

### Attempt 1 pre-capture failure and target-port fix (2026-12-31, NON-GATE)

- Frozen manifest 56d53953 (commit cd5e646a) passed root approval, A1 preflight and host/approval/hash checks at 10:00:15Z, then stopped before any capture: `phase normal: KeyError: 'port'`, status BLOCKED_PREFLIGHT_OR_STARTUP exit 4, 0/210 sessions.
- Root cause: the real approved manifest topology has `target: {bind, tcp_port, udp_port, implementation}` (no `port`), while unit fixture `make_manifest()` used `target: {port, udp_port}`, masking seven legacy `target['port']` reads in pilot.py.
- Fix: `validate_manifest` requires integer `topology.target.tcp_port` and `udp_port` in 1..65535; helper `target_tcp_port(man)` is used by S2 config, tunnel/normal target startup and namespace checks; fixture uses real `tcp_port` shape; regressions assert legacy `port` key is rejected and S2 generated server/client configs use 19001 from `tcp_port`. No capture, population, window or gate change.

### Attempt 2 harness false-fail and Amendment 04 (2026-12-31, NOT_A_GATE)

<!-- privacy-scan: allow-next-line ip.private reason="Historical pilot evidence quote of synthetic netns test fixture addresses; not deployed hosts" -->
- Frozen attempt 2 (manifest cafd28bc, commit a664aa0d) passed approval/preflight and ran 91/210 normal sessions (web/streaming/bulk 30 each ok; first conferencing seq91 11:04:11–11:04:42Z) before stopping BLOCKED_PILOT_EXECUTION exit 4. Session 91 worker integrity clean (472,534 B, flows 676, worker_rc 0, errors []), kernel drops 0, but BPF `host 172.31.50.2 and host 172.31.50.1` captured 2 ARP/non-IP frames; `shape_records` counted packets_total 1346, matched 1344, skipped 2, so attr_ok false -> ok false. Frozen attempt2 evidence is sealed under runs/c1-pilot-run-20261231-attempt2/ and reports/anti-detect-eval-c1-routed-pilot-attempt2-result.md; no gate/resource-pass claim, no reclassification.
- Amendment 04 code: frozen capture BPF is now IPv4-only `ip and host <client_ip> and host <server_ip>` (`PILOT_BPF_TEMPLATE`, `pilot_bpf_filter`); `validate_manifest` requires exact capture.bpf_filter, bpf_filter_values matching topology, and `post_worker_drain_s=0.5`. Shape stats and pcap analysis report explicit `non_ip_packets` and `ip_mismatched_packets`; `pcap_attribution_ok` fails closed on any skipped/non-IP/mismatched packet. After a clean worker exit, `_capture_and_run_session` waits 0.5 s drain before SIGINT to tcpdump so tail echo/ACK packets can flush; no attribution or drop invariant weakened.
- Tests: pilot suite 15 tests (14 pass/1 POSIX skip), including ARP-in-real-shaped-pcap regression (Ethernet/IPv4/UDP + ARP request/reply + mismatched IPv4, snaplen 96) and BPF/drain manifest validation; full fast suite 52 tests. Attempt 2 evidence remains immutable; attempt 3 needs fresh tar/manifest/window and new exact-hash approval after A1 released by P6c.
