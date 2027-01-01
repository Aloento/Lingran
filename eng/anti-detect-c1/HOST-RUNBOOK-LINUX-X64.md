# C1 release-gate Linux x86_64 host runbook (standard, explicit low-spec and ci-small profiles; NOT A GATE CLAIM)

Status: R4 (2027-01-01, branch `v1/agent/anti-detect-r4`, base `d882324f`). The harness now has an explicit `evaluation_profile` (`standard` when omitted, or `low-spec`) and an adapted S2 peer driver for the converged default transport (`StreamCoreV1` shared UDP + `T1/TLS-TCP` fallback). A real low-spec Linux x86_64 smoke measurement completed **27/27 sessions** and wrote `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`; it is measurement-only and explicitly **not original C1, not a completed C1 gate and not a verdict**. No full gate manifest is approved, no custodian/R1/R2 exists, and no 30k/50k-session gate capture, LightGBM training or package evaluation has run. This file and the Chinese companion are requirements and commands for a human lead to execute on an authorized, exclusive Linux x86_64 host. They never create an approval or a verdict. 中文版：[HOST-RUNBOOK-LINUX-X64.zh-CN.md](HOST-RUNBOOK-LINUX-X64.zh-CN.md).

**ci-small follow-up (2027-01-01, branch `v1/agent/anti-detect-ci-small`, based on main `89e235a0`):** the harness now also accepts an explicit `evaluation_profile: "ci-small"` for the lower-cost statistical evaluation (3,000 normal + 360 tunnel sessions, 5%/10% alpha grid, distinct `C1_CI_SMALL_*` labels and the same low-resource host floors as low-spec). Standard and low-spec tables below are unchanged; no ci-small smoke, capture, package, model or R1/R2 run exists yet. Use the paired documentation [English ci-small preregistration and runbook](../../docs/en/anti-detect-ci-small.md) / [中文](../../docs/zh-CN/anti-detect-ci-small.md) and [README.md](README.md) for the ci-small contract, required manual inputs, time/budget planning and checklist. ci-small is a separate reduced profile and is never original C1 or a low-spec original-corpus result.

## 1. Hard host gates enforced by the current harness

| Gate | Standard profile (omitted/default) | Low-spec profile (`evaluation_profile: "low-spec"`) | Source |
| --- | --- | --- | --- |
| OS / architecture | Linux x86_64 (`x86_64`/`amd64` normalized) | Same | `gate.py` platform/arm checks; `_validate_platform` |
| CPU | `platform.cpu_count` integer `>= 4`, equal to real `os.cpu_count()` | integer `>= 2`, equal to real `os.cpu_count()` | `GATE_MIN_CPU_COUNT`, `GATE_LOW_SPEC_MIN_CPU_COUNT`, `_validate_platform`, preflight/smoke actual-count checks; never fake this field |
| Available memory | Baseline and load `MemAvailable >= 4 GiB`; failure `low_mem_available` | Baseline and load `MemAvailable >= 1 GiB`; same failure kind | `host_load_limits`, `evaluate_host_load_baseline`, `evaluate_host_load_phase`, `LOW_SPEC_MEM_AVAILABLE_MIN_BYTES` |
| Disk | `host_load_limits` root minimum 25 GiB; smoke start free `>= 4 GiB` | root minimum 8 GiB; smoke start free `>= 10 GiB` | `RESERVE_BYTES`, `LOW_SPEC_ROOT_FREE_MIN_BYTES`, `LOW_SPEC_START_FREE_MIN_BYTES`, `GATE_SMOKE_MIN_FREE_BYTES`; preflight additionally requires root free `>= budget.hard_disk_cap_bytes + budget.disk_reserve_bytes` (human-chosen manifest caps), and `deploy_root`/`output_root` must be absolute non-`/tmp` paths |
| Quiet host / load policy | Baseline loadavg1 `<= max(1.5, 0.5*ncpu)`, PSI some avg10 CPU/IO/memory `<= 5/10/5`; during load loadavg1 `<= max(2.0, 0.75*ncpu)`, PSI `<= 10/20/10`, CPU busy `< 85%`, no bench-lab process, swap free must not decrease; any anomaly fails closed | Same PSI/load/CPU-busy/swap/bench-lab rules; only the CPU floor and memory/root-disk floors differ | `host_load_limits(ncpu, profile)`, `evaluate_host_load_baseline(..., profile)`, `evaluate_host_load_phase(..., profile)`, `_load_monitor(..., profile)`; `runtime.host_load_policy` must equal `host_load_limits(cpu_count, evaluation_profile)` exactly |
| Privileges and tools | Gate capture/smoke run as root (`euid 0`; CAP_NET_ADMIN/CAP_NET_RAW); `ip`, `tcpdump`, `openssl` on PATH; `capture.tcpdump_bin` an existing file; `/var/run/netns` exists; `/sys/class/net/<platform.ns_uplink>` exists; Python dependencies from `requirements.txt` pinned in the approved environment (`pip freeze`) | Same | `gate.py` preflight/smoke checks; `requirements.txt` |
| Routed topology | `path.kind = routed_external_peer`; `path.peer_host == path.target_host` non-loopback IPv4; distinct target TCP/UDP ports; `platform.gateway_ip` non-loopback IPv4 inside `prefix_len` 1..30; `platform.ipv4_pool` contains at least `normal.slots` unique non-loopback addresses in the subnet excluding gateway; `peer.namespace` is null or pre-created (not starting `c1g-`), with no-namespace mode requiring `peer_host` to be host-local; S2/U2/target listener ports distinct | Same | `gate.py` `_validate_platform`, path/peer validation, preflight/smoke checks |

`gate.py` and `pilot.py` paths above are relative to `eng/anti-detect-c1/c1/`. The low-spec profile lowers only the listed host floors and adds honest non-original-C1 labels; it does **not** change the frozen workloads, splits, sample counts, rate caps, statistical gates or verdict thresholds.

## 2. Host observations and real low-spec smoke evidence

- **Earlier E2 host (historical audit, not used for capture):** 2 vCPU, `MemTotal` 951 MiB, `MemAvailable` about 243 MiB, swap 2047 MiB with about 1006 MiB used, root 39 GiB free, `/tmp` tmpfs 476 MiB, and other services running. It fails even low-spec memory (951 MiB total is below the 1 GiB `MemAvailable` floor) and was used only for lightweight existing Python harness checks in an isolated self-created directory, removed afterwards. Changing the manifest to claim more CPU/memory is forbidden.
- **R4 smoke host (2027-01-01, address and observed hostname withheld from the repository):** authorized and coordinated exclusive Linux x86_64 host, 4 vCPU, total memory 8,069,894,144 bytes (~7.52 GiB), baseline `MemAvailable` 7,410,984 kB (~7.07 GiB), root free ~62.09 GB (~57.8 GiB), loadavg about 0.00/0.06/0.03, swap 0, PSI 0, no competing bench processes. It satisfies both the standard numeric smoke floors (4 CPU, >4 GiB available, >25 GiB free) and the low-spec floors; the manifest was deliberately labeled `evaluation_profile: low-spec` and all outputs carry low-spec labels. The smoke reused a pre-created peer network namespace with a routed macvlan and upstream binaries staged only on the host (never committed).
- **Smoke result:** manifest draft SHA-256 `2df6355e6d255be169d36bdc87cdff2419fa03124775d7e34d8711605d7cc508`; harness gate-smoke phase started `2027-01-01T17:16:36Z` and result was created `2027-01-01T17:22:31Z` (~6 min wall); `gate_status=C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`, `evaluation_profile=low-spec`, `final=true`, `measured_only=true`, `all_sessions_ok=true`. All **27/27 sessions** completed: 15 normal (5 profiles x 3) and 12 tunnel (S2 and U2 x W1..W6 x 1), `sessions_per_profile=3`, each session `completed`, `integrity_ok`, `timed_out=false`, `errors=[]`; per-session records carry `evaluation_profile=low-spec` and `gate_status=C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`. Code freeze OK: 17 files, tree SHA-256 `409dcf1a1915a88cba4d2b497890bbcb0f8cb67e4f4922dd7fe5e80e2ef8864a`; artifact hashes OK: S2 `Lingran.ServerHost` `c206bd3a7877cb2071fd8d3902f10ca2ef2522b82cb7ab2d1304a4ba9dcf38fa`, S2 `cli/lingran` `b246f0e5f1515b7bc9f510158b13e00df7ce2d5685e2c723e5af130318adfb1f`, U2 `yamabiko` `f115e27ce4f7ef3efc8d484ae1be274a30fdb21f6d9370ff587feae97bcc3abd`, upstream `tsubasa-tun` `44eabf4f4fc2ea1ae6ae4c8d534758265a02df58ad940c130fcdd203859a0fad`.
- **Peer/readiness/cleanup evidence:** before stop, live readiness was true for target TCP/UDP echo, S2 (`udp_bound` true, `tcp_fallback_bound` true, ready log tokens `serve: listening`, `profile: streamCoreV1`, `streamcore: ... alpn=ts1-streamcore/1`, `tcp-fallback: carrier=T1/TLS-TCP`), and U2 (`udp_bound` true). After stop: all three peer processes stopped (`rc=0`, none alive), `processes_remaining=0`, cleanup errors `[]`, generated paths removed with `remaining=[]`; stopped `ready=false` status was not treated as readiness. The peer was a real routed peer namespace with real VPN/TUN processes, not loopback mocks.
- **Host load evidence:** 70 samples under low-spec limits for 4 CPU (`mem_available_min_bytes=1,073,741,824`, `root_free_min_bytes=8,589,934,592`). loadavg before 0.0/0.0557/0.0317, after 0.1831/0.1963/0.0947, max sample 0.6797; CPU utilization overall 3.78%, max sample interval 26.52%; `MemAvailable` before 7,493,537,792, after 7,560,192,000, min 7,217,360,896 bytes (~6.72 GiB); root free before 62,090,493,952, after 62,067,822,592, min 62,067,785,728 bytes (~57.8 GiB); anomalies `[]`, `anomaly_detected=false`, `sample_errors=[]`, `monitor_thread_stuck=false`.
- **Smoke output size:** total 22,612,995 bytes (~22.6 MB), raw-shape 22,091,379 bytes, features 89,116 bytes. Raw evidence (including the smoke manifest copy and per-session JSON/log/feature files) is archived outside tracked files; no host addresses, hostnames, tokens, keys or raw captures are committed to the repository. The smoke manifest copy itself is not a reusable frozen gate manifest.
- **Defects found and fixed by the two failed real attempts before success:** (A) the top-level S2 cover listener initially used the same TCP port as the T1 fallback, so S2 failed fast with `host.quic_stream_start_failed`; `_s2_cover_listener_port` now selects a distinct TCP port skipping target/S2/U2/proxy ports, and config/readiness tests assert it. (B) the macvlan session tag derived from the attempt tag contained hyphens and was too long, producing `C1Error: invalid macvlan session tag` after peers were ready; `_run_one_gate_session` now passes `secrets.token_hex(4)` and a regression asserts the tag contract. Failed attempts wrote no success measurement and their remote output directories were deleted.
- **Measured bytes from this low-spec smoke (recommended manifest fields use profile max; both candidates produced identical tunnel byte totals):**

| Normal profile | 3-session values (bytes) | Mean (bytes) | Recommended max (bytes) |
| --- | --- | --- | --- |
| web | 663,552; 1,105,920; 1,181,696 | 983,722.67 | 1,181,696 |
| streaming | 1,310,720 x 3 | 1,310,720.0 | 1,310,720 |
| bulk | 1,327,482 x 3 | 1,327,482.0 | 1,327,482 |
| conferencing | 472,154; 472,256; 472,407 | 472,272.33 | 472,407 |
| api | 1,493,806; 1,495,501; 1,496,524 | 1,495,277.0 | 1,496,524 |

| Tunnel workload | S2 bytes (1 session) | U2 bytes (1 session) |
| --- | --- | --- |
| W1 | 0 | 0 |
| W2 | 204,800 | 204,800 |
| W3 | 2,097,152 | 2,097,152 |
| W4 | 14,500,000 | 14,500,000 |
| W5 | 2,097,152 | 2,097,152 |
| W6 | 1,048,576 | 1,048,576 |

Using only these smoke maxima at the frozen target tier gives a raw-only lower bound of ~86.7 GB (~80.7 GiB) for normal+tunnel session bytes before wire overhead, safety headroom, feature/output storage and retries; the ~58 GiB free root of the smoke host is therefore not sufficient for a full target-tier capture without larger storage or a separately approved scope (the frozen original C1 corpus/minima are unchanged). These are one-session-per-cell smoke observations, not a substitute for the full corpus or a validation of classifiability.

## 3. Inputs a human lead must provide before smoke or capture

| Input | Required content and validation |
| --- | --- |
| Governing hashes | `governing.plan_v1_2_sha256` and `governing.c1_design_sha256` must equal the frozen constants in `c1/common.py`/`c1/gate.py`. `governing.preregistration_path` must be a non-placeholder path and `governing.preregistration_sha256` a 64-hex SHA-256 of the authoritative frozen pre-registration content. The old `RELEASE-GATE-PREREGISTRATION.md` was removed from current main during documentation cleanup and is not present in this tree; a real gate manifest must be backed by a lead-supplied frozen governing document/path/hash (the smoke draft used a README hash only as a draft identifier, not as gate authorization). |
| Evaluator freeze | `evaluator.commit` is the exact git SHA; `evaluator.files` freezes every `c1/**/*.py` file (hash + bytes), including all 15 critical files listed in `gate.py`. `verify_gate_code_freeze` rejects missing, extra, or modified files. `--code-root` must point at an LF-exact directory containing `c1/` at its root (here `eng/anti-detect-c1`). Any future edit to harness Python requires a fresh freeze. The R4 real smoke used code commit `4c308407a07285e894a7689304fd98bda13385b9`; final docs commits do not change `c1/**/*.py`. |
| S2 candidate artifacts | Built from the exact Lingran commit on Linux x86_64 and placed under `runtime.deploy_root` (example `/home/ubuntu/c1-release/`). Manifest needs `artifacts.candidates.S2.commit`, archive SHA-256, and a non-empty `binaries` table of relative path -> `{sha256, bytes}` for every executable/library used, including at least the client entrypoint and `peer.s2.server_binary`. Example launch command: `/home/ubuntu/c1-release/cli/lingran run --config /home/ubuntu/c1-release/config/s2-client.json --trust-root /home/ubuntu/c1-release/config/root.pem` (self-contained CLI folder build; a single-file `bin/lingran` works if staged there). Server binary is invoked as `Lingran.ServerHost serve --config <deploy>/<server_config> --allow-external-certificate-files`, token issuance as `Lingran.ServerHost token issue --store <token_store_dir> --label <token_label> --lifetime-days <n>`. The harness generates S2 server/client configs with `quicStream.profile: streamCoreV1` and `tcpFallback: true` (shared UDP + T1/TLS-TCP fallback on the same peer port) plus a distinct top-level cover listener port; readiness requires live logs for `streamCoreV1`, `streamcore ... alpn=ts1-streamcore/1`, and `tcp-fallback: carrier=T1/TLS-TCP`, plus UDP and TCP fallback binds in the peer namespace. |
| U2 upstream artifacts | Official upstream `tsubasa-tun`/`yamabiko` Linux x64 binaries supplied by the lead under `deploy_root`; no upstream or driver binaries are committed to this repository and no upstream source is copied. The R4 smoke used official v314.03 assets verified against their official SHA-256 sums outside the repository; manifest needs `artifacts.candidates.U2` (commit, archive SHA-256, binaries) and `artifacts.upstream` (version, archive SHA-256, binaries including `peer.u2.server_binary` and any native libraries). Client launch command must reference generated `config/u2-yamabiko.toml` and use env reference `TSUBASA_PASSWORD: ENV:TSUBASA_PASSWORD`; server is invoked with `-mode server -listen ... -tun ... -tun-addr ... -fec -streams -transport udp`. Verify the actual asset CLI flags/hashes before freezing. |
| Fresh deploy layout | Use a fresh directory, for example `/home/ubuntu/c1-release/` (not `/tmp`), on a persistent filesystem, with no `results/` yet and none of the harness-generated paths existing: `peer.s2.server_config`, `client_config`, `root_cert`, `pki_dir`, `token_store_dir`, `peer.u2.client_config`. The harness writes these with exclusive creation and refuses reuse. Suggested: `bin/` and/or `cli/` for frozen binaries, `lib/` for native libraries, `config/` and `runtime/` as generated-path parents. |
| Profile choice | Top-level `evaluation_profile` is optional: omitted or `"standard"` keeps the original 4 vCPU / 4 GiB / 25 GiB floors and original `C1_GATE_*` labels; `"low-spec"` explicitly opts into 2 vCPU / 1 GiB / 8 GiB floors and `C1_LOW_SPEC_*` labels/notice. Unknown values fail closed. A low-spec artifact must never be reported as original C1, a completed C1 gate or a superiority verdict. |
| Roles / independence | `custodian`: non-placeholder `name`, `key_delivery` (out-of-band), `holds_labels_until_adjudication: true`; the custodian must be independent of S2 authors and the red team and holds the Fernet key (32-byte hex, injected only via `C1_CUSTODIAN_KEY_HEX`) and sealed labels until all submissions are locked. `red_team`: distinct non-placeholder `r1_name` and `r2_name`, `protocol_document_sha256` (64-hex SHA-256 of the lead-supplied frozen red-team protocol document), `independent_of_candidate_authors: true`, `blind_before_unblinding_attested: true`. R1 reproduces evaluator holdout scores, calibration scores, thresholds and metrics; R2 trains its own blind detector on D only, freezes and signs scores + calibration scores on B before unblinding. No placeholder or invented identity is accepted by `validate_gate_manifest`; the old `HANDOFF-REDTEAM.md` was removed from current main, so the frozen protocol must be supplied by the lead. |
| Window and approval | `window_request` has `earliest_start_utc`, `latest_end_utc`, `max_duration_hours <= 168`; `approval_request` is only a four-field template (`schema=c1-release-gate-approval-v1`, `decision=APPROVE_C1_GATE_CAPTURE`, `gate_status=C1_GATE_CANDIDATE`, non-placeholder `scope`), never an approval. The release lead later issues a separate exact-hash approval JSON with `approved_manifest_sha256`, `granted_by`, `granted_at_utc`, matching `scope`, all five flags true (`host_exclusive_confirmed`, `no_gate_verdict_claim_acknowledged`, `frozen_artifacts_accepted`, `custodian_and_redteam_assignments_accepted`, `exact_manifest_only`), and `granted_window_utc` inside the request and current time. Harness code never writes an approval; this remains mandatory even for a low-spec-labeled gate run. |

### Profile output status labels

| Stage | Standard | Low-spec (`evaluation_profile: "low-spec"`) |
| --- | --- | --- |
| Plan | `C1_GATE_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` | `C1_LOW_SPEC_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` |
| Smoke measurement | `C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` | `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` |
| Capture candidate (summary/ledger/sessions) | `C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT` | `C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1` |
| Package status | `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM` | Same package status, with `evaluation_profile: "low-spec"`, profile notice and matching low-spec capture labels validated in attestation/manifest; never original C1 evidence |

### Manifest field checklist (fail-closed values)

- `evaluation_profile` (optional top-level): `"standard"` (default when omitted) or `"low-spec"`; anything else is rejected. Propagated through plan, session ledger, capture summary, smoke result, package attestation and verify result; plan profile must equal manifest profile.
- `platform`: `os: "linux"`, `arch: "x86_64"`, real `hostname`, real `cpu_count` (`>= 4` standard, `>= 2` low-spec), actual `ns_uplink`, `prefix_len` 1..30, non-loopback `gateway_ip`, `ipv4_pool` length >= `normal.slots`.
- `runtime`: absolute non-`/tmp` `deploy_root`; `output_root` must equal `<deploy_root>/results`; `host_load_policy` exactly the JSON returned by `host_load_limits(cpu_count, evaluation_profile)`.
- `path`: `kind: "routed_external_peer"`, `peer_host == target_host` non-loopback IPv4, distinct `target_tcp_port` and `target_udp_port` in 1..65535.
- `candidates`: exactly `S2` and `U2`; absolute `launch_cmd[0]` under `deploy_root` and listed in that candidate frozen binaries; `proxy_host: "127.0.0.1"`; distinct `proxy_port`; `ready_timeout_s` 5..120; env literals non-placeholder or `ENV:NAME` references. S2 env must reference the issued token via `ENV:<token_env>`; U2 env must reference `ENV:<password_env>`.
- `capture`: `isolation: "per_session_netns"`, `vantage: "client_edge_macvlan"`, `snaplen: 96`, `orig_len_preserved: true`, `keep_audit_pcap: false`, `buffer_kib >= 4096`, `post_worker_drain_s: 0.5`, `bpf_template: "ip and host {client_ip} and host {peer_host}"`, `fresh_candidate_process_per_session: true`, `require_kernel_drops_zero: true`, `tail_gap_gate_condition: false`, `max_block_attempts` 2..5, absolute `tcpdump_bin`.
- `peer`: exactly `bind_host`, `namespace`, `s2`, `u2`; `bind_host` is `0.0.0.0` or a non-loopback IPv4. `s2` has exactly `server_binary`, `listener_port`, `server_config`, `client_config`, `root_cert`, `pki_dir`, `token_store_dir`, `token_label`, `token_lifetime_days`, `token_env`, `ready_timeout_s`; `u2` has exactly `server_binary`, `listener_port`, `client_config`, `password_env`, `tun_name`, `tun_addr`, `ready_timeout_s`. All generated paths are fresh relative paths distinct from frozen artifacts and each other; all listener ports are distinct. The harness derives the S2 top-level cover listener port on a separate port from target/s2/u2/proxy ports.
- `tunnel`: `candidates: ["S2","U2"]`, `workloads: ["W1",...,"W6"]`, `rounds: 15`, `per_cell_per_round` 4 (minimum tier) or 8 (target tier), integer `seed`.
- `normal`: `total` 30000 or 50000, `rounds: 15`, `observation_s: 30.0`, frozen five profiles in order, `slots` 1..64, integer `seed`, `rate_cap_version: "normal-shared-bucket-v2"`, exact frozen rate caps (web 0.35, streaming 0.45, bulk 0.40, conferencing 0.25, api 0.40 Mbit/s), `udp_port` equal to the target UDP port for generated configs.
- `budget`: `measured_profile_bytes` for five profiles (all > 0), `measured_tunnel_bytes` for W1..W6 (>= 0), `smoke_sessions_per_profile >= 3` measured (not guessed), `wire_overhead_factor` 1.0..1.25, `safety_headroom_fraction` 0.10..0.50, positive `hard_transfer_cap_bytes` and `hard_disk_cap_bytes` (choose real caps within schema policy), `disk_reserve_bytes`, `projected_disk_bytes_target >= 0`; target projection and required headroom must fit. Populate measured bytes from smoke output (`recommended_manifest_fields`), never invent them; low-spec smoke values remain low-spec measurements only.
- `artifacts`: exactly `candidates` with `S2`/`U2` and `upstream`; each needs commit/version as applicable, 64-hex archive SHA-256, non-empty binaries table with per-binary 64-hex SHA-256 and non-negative integer bytes.
- `custodian`, `red_team`, `window_request`, `approval_request` as above; the full gate manifest requires them (smoke draft intentionally omits budget/roles/window). Unknown keys and placeholder values are rejected recursively.

## 4. Ordered commands on an authorized host

Run from a checkout of the exact code commit with the LF-exact evaluator directory available. Install Python dependencies in an isolated environment and record `pip freeze` in the run record. The real low-spec smoke host installed numpy and ran this Python 3 harness with the system interpreter; a full gate/training environment should install and pin all `requirements.txt` dependencies (numpy, scipy, lightgbm, cryptography, scikit-learn). Do not edit harness Python without re-freezing; the R4 tree already supports the converged StreamCoreV1/T1 driver.

```bash
cd /home/ubuntu/lingran/eng/anti-detect-c1
python3 -m venv /home/ubuntu/c1-venv
/home/ubuntu/c1-venv/bin/pip install -r requirements.txt
/home/ubuntu/c1-venv/bin/pip freeze > /home/ubuntu/c1-work/pip-freeze.txt
/home/ubuntu/c1-venv/bin/python -m unittest discover -s tests -v
```

1. **Smoke measurement (NOT_A_GATE, pre-freeze).** The draft must contain valid operational fields (`schema`, `mode`, `gate_status`, `run_id`, `governing`, `platform`, `runtime`, `path`, `candidates`, `capture`, `tunnel`, `normal`, `peer`, `evaluator`, `artifacts`) and may set top-level `evaluation_profile: "low-spec"`; budget/roles/window/approval are intentionally not required for smoke, and included fields must not be placeholders. It still verifies the evaluator freeze, artifacts, real host CPU/memory/load policy for that profile, and real peer processes. Run as root on the exclusive host, using a fresh output directory under `deploy_root` other than `results/`:

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate smoke \
  --manifest-draft /home/ubuntu/c1-work/manifest.smoke-draft.json \
  --deploy-root /home/ubuntu/c1-release \
  --out /home/ubuntu/c1-release/smoke-20270101-a \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --sessions-per-profile 3
```

Smoke runs 15 normal sessions (5 profiles x 3) and 12 tunnel sessions (S2/U2 x W1..W6 x 1) through the real routed/tcpdump path with live peer readiness and cleanup gating. Success writes `gate-smoke-measurements.json` with `gate_status=C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` for standard or `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` with `evaluation_profile=low-spec`/`profile_notice` for low-spec; any failure writes `gate-smoke-error.json` with `final=false` and exits 2. Smoke is not a gate, cannot satisfy H1–H6/C1, and the output directory must not be reused or placed at `runtime.output_root`.

2. **Complete and freeze the full manifest.** Use the smoke `recommended_manifest_fields` (`measured_profile_bytes`, `measured_tunnel_bytes`, `smoke_sessions_per_profile`, plus `evaluation_profile` and `host_load_policy`), then add chosen wire factor/headroom, real caps, real roles, independence attestations, governing hashes, window request, approval request template, and real artifacts. Recompute evaluator freeze over all `c1/**/*.py`. Validate and hash:

```bash
sha256sum /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate validate --manifest /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate plan --manifest /home/ubuntu/c1-work/manifest.json --out /home/ubuntu/c1-work/plan-<run_id>
```

`validate` prints the deterministic projection (sessions, wire bytes, estimated pure observation hours); `plan` writes hashed schedules under a fresh plan directory and tags low-spec plans `C1_LOW_SPEC_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT`. Do not reuse a plan directory or output root.

3. **Lead-issued approval.** The release lead reviews the exact manifest SHA-256 and issues the separate approval JSON described in section 3. This cannot be generated by an agent or by the harness; it is required for both standard and low-spec-labeled gate runs.

4. **Host preflight** (root, current time inside the granted window):

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate preflight \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

Preflight checks approval hash/scope/flags/window, evaluator freeze, artifact hashes, real hostname/arch/cpu count, root privileges, profile-matching baseline load/memory/disk, required tools, `/var/run/netns`, uplink, peer namespace/host IP, and that generated paths are absent. It fails closed if any check fails.

5. **Capture candidate** (root, exclusive host, inside granted window; do not run other tests or TUN/bench work concurrently):

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate run \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --plan-dir /home/ubuntu/c1-work/plan-<run_id> \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

Exit 0 writes a capture candidate (`capture-summary.json`, `capture-ledger.json`, `features/all.jsonl`) with `gate_status=C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT` for standard or `C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1` for low-spec; a plan/manifest profile mismatch fails closed. Any anomaly/failure writes a `final=false` summary and exits 2. Keep raw results outside `tmp/` and never edit frozen evidence.

6. **Custody package and red-team handoff.** The custodian supplies `C1_CUSTODIAN_KEY_HEX` out of band (never in argv/logs/repo); the evaluator builds and verifies the encrypted D/B/custodian package, then prepares handoff outputs:

```bash
sudo env C1_CUSTODIAN_KEY_HEX="<injected out of band>" /home/ubuntu/c1-venv/bin/python -m c1.package build \
  --manifest /home/ubuntu/c1-work/manifest.json --approval /home/ubuntu/c1-work/approval.json \
  --capture-dir /home/ubuntu/c1-release/results/<capture-dir> --out /home/ubuntu/c1-work/package \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 --deploy-root /home/ubuntu/c1-release
/home/ubuntu/c1-venv/bin/python -m c1.package verify --package-dir /home/ubuntu/c1-work/package \
  --manifest /home/ubuntu/c1-work/manifest.json --approval /home/ubuntu/c1-work/approval.json \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 --deploy-root /home/ubuntu/c1-release
/home/ubuntu/c1-venv/bin/python -m c1.package handoff --package-dir /home/ubuntu/c1-work/package --out /home/ubuntu/c1-work/handoff
```

Package status is derived only from validated capture ledger/schedules/manifest/approval/code/artifacts and is `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM` with the manifest evaluation_profile/notice; it is never a verdict or original C1 evidence for low-spec. The evaluator trains with `python -m c1.cli train --dev D/features.jsonl --out <model-dir>` and scores blind B once with `python -m c1.cli evaluate ... --enforce-minima --gate-requested`; independent R1/R2 submissions and adjudication use the lead-supplied frozen protocol and `python -m c1.cli adjudicate ...`. Custodian labels, calibration scores, independent R1 reproduction, blind R2 scoring/signing before unblinding, and independent review are all still required; none is supplied by this runbook.

## 5. Time and resource plan (honest)

- The low-spec profile changes host floors/labels only: frozen session counts, rounds, observation durations, workloads, rate caps and statistical thresholds are unchanged. Target tier: 50,000 normal sessions and 1,440 tunnel sessions; minimum tier: 30,000 normal and 720 tunnel.
- `_validate_budget` pure observation time: normal is `sum(ceil(round_count / slots) * 30 s)` across 15 rounds; tunnel is `sum(sessions_per_workload * max_observation_s(W))` with W1..W6 = 30, 120, 90, 30, 60, 90 s. At target tier this is **28 h tunnel** plus **13.125 h normal at 32 slots** (**6.625 h at 64 slots**) = **41.125 h** (or **34.625 h** at 64 slots) pure observation before setup, retries, peer startup and analysis. At minimum tier: **14 h tunnel** plus **7.875 h normal at 32 slots** (**4 h at 64 slots**) = **21.875 h** (or **18 h** at 64 slots). The approval window maximum is 168 h and must include setup plus retries; capture fails closed if it exits the granted window.
- Real low-spec smoke: 27 sessions took ~6 min wall (17:16:36Z to 17:22:31Z) including peer startup/readiness, capture, load monitoring and cleanup on 4 vCPU / ~7.07 GiB available / ~58 GiB free. This is a mechanics smoke only and says nothing about the full-corpus wall time, classifier separability or a gate outcome.
- Resource sizing: README plan recommends 4–8 vCPU / 16–32 GB RAM capture host, 8–16 vCPU / 32 GB training host, isolated red-team VM, ~100 GB disk and ~100 GB transfer. Smoke-derived target-tier raw-only byte lower bound is ~86.7 GB (~80.7 GiB) before wire factor/headroom/features/output, so the 58 GiB-free smoke host cannot hold a full target-tier capture; a larger disk or an explicitly approved reduced-scope plan (not yet defined; original C1 minima unchanged) is required.
- E2 (2 vCPU, 951 MiB total RAM) fails even low-spec memory and must not be used for capture. The R4 smoke host passes low-spec floors (and also meets standard numeric CPU/memory/root-free floors), but a full gate run still requires a complete manifest, human roles, lead approval, sufficient storage and full dependencies; no such run has occurred.

## 6. Harness and sample comparability gaps (read before claiming anything)

- **R4 now uses the converged default transport.** `_generate_peer_assets` generates S2 `quicStream.profile: "streamCoreV1"` with `tcpFallback: true`, a distinct top-level cover listener TCP port, and client config `{"profile": "streamCoreV1", "tcpFallback": true}`; readiness verifies both StreamCoreV1 and T1/TLS-TCP logs plus UDP/TCP binds. The old R3 limitation (hardcoded `http3Exit`/`u2Look`, no StreamCoreV1/T1 driver) is fixed and has real Linux smoke evidence for S2 (StreamCoreV1/T1 fallback) and U2 (official v314.03). This was a 27-session low-spec smoke only; it is not a full gate capture and proves no classifier or active-probe superiority.
- **No full C1 gate evidence exists.** No custodian, independent R1/R2, lead approval, frozen governing preregistration/red-team protocol document, full 30k/50k corpus, LightGBM training, package build or adjudication has run. Offline/loopback C# active-probe tests (T1 and StreamCore host tests) and the low-spec smoke cannot replace a routed C1 corpus, independent roles, or statistical superiority.
- **No old frozen Tsubasa samples are available.** `tmp/v1.0.0-run` reports, frozen packages and archives were lost in the disk-full rebuild; historical hashes such as `650bcc98`, `f955a02b`, `4fa40b8f` are provenance/VOID and cannot be re-used or compared as current measurements. Raw R4 evidence is archived outside tracked files; this runbook does not reconstruct or overwrite historical evidence.
- **Comparability with old Tsubasa samples cannot be asserted** for transport-shape/active-probe claims without a fresh, pre-registered, same-host, same-workload measurement and re-freeze. Old candidates ran on different hosts/topologies and historical frozen samples are absent. No H1–H6, ARM64 parity, C1 PASS, original-C1 result or superiority over Tsubasa or commercial tools is claimed here.
- **Low-spec is not original C1.** It is an explicit reduced-resource profile with honest `C1_LOW_SPEC_*` labels/statuses and notice; never relabel low-spec smoke/capture/package artifacts as standard C1 or full gate evidence.

## 7. Related files

- [中文版运行手册](HOST-RUNBOOK-LINUX-X64.zh-CN.md)
- [Harness README](README.md)
- [NON-GATE campaign manifest example](campaign-manifest.example.json)
- [English status page](../../docs/en/status.md) and [Chinese status page](../../docs/zh-CN/status.md)
- [Lingran.TlsTcp tests](../../tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs) and [StreamCore host tests](../../tests/Lingran.ServerHost.Tests/StreamCoreServerHostTests.cs)
