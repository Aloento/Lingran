# C1 release-gate Linux x86_64 host runbook (minimum executable package; NOT A GATE CLAIM)

Status: offline preparation only (2027-01-01, branch `v1/agent/anti-detect-r3`, base `fe27e207`). No manifest is approved, no custodian/R1/R2 exists, and no C1 capture has run. The E2 host offered for C1 was inspected and fails hard code gates (2 vCPU, 951 MiB RAM); see section 2. This file and the Chinese companion are requirements and commands for a human lead to execute on a qualified, authorized, exclusive Linux x86_64 host. It never creates an approval or a verdict. 中文版：[HOST-RUNBOOK-LINUX-X64.zh-CN.md](HOST-RUNBOOK-LINUX-X64.zh-CN.md).

## 1. Hard host gates enforced by the current harness

| Gate | Exact requirement (source) | E2 observation (2027-01-01 16:25 UTC) |
| --- | --- | --- |
| OS / architecture | Linux x86_64 (`gate.py:196,1783,1920`; `x86_64`/`amd64` normalized) | Ubuntu 26.04.1 LTS, kernel `7.0.0-1015-oracle`, x86_64: pass |
| CPU | `platform.cpu_count` must be an integer `>= 4` (`gate.py:61,198-199`) and must equal the real host `os.cpu_count()` (`pilot.py:651-654`, checked at `gate.py:1927-1928,1788`). Never fake this field. | 2 vCPU AMD EPYC: **FAIL** (`platform.cpu_count must be an integer >= 4`). |
| Available memory | At baseline and during load, `MemAvailable >= 4 * 1024^3` bytes (`pilot.py:434,575,593-597`; checked before smoke at `gate.py:1929-1930`). The failure kind is `low_mem_available`. The README resource plan recommends 16–32 GB RAM for the capture host. | `MemTotal` 951 MiB, `MemAvailable` about 243 MiB, `SwapTotal` 2047 MiB (~1006 MiB used): **FAIL**, physically impossible to reach 4 GiB. |
| Disk | Root free must be at least `budget.hard_disk_cap_bytes + budget.disk_reserve_bytes` (`gate.py:1792-1794`); reserve constant is 25 GiB (`pilot.py:99`). Smoke also requires root free `>= 4 GiB` (`gate.py:71,1932`). `runtime.deploy_root` and `output_root` must be absolute paths not starting with `/tmp` (`gate.py:230-234`). | Root available 39 GiB (meets 25 GiB reserve); `/tmp` is a 476 MiB tmpfs (must not be used for deploy/output). |
| Quiet host / load policy | Baseline loadavg1 `<= max(1.5, 0.5*ncpu)`, PSI some avg10 CPU/IO/memory `<= 5/10/5`; during load loadavg1 `<= max(2.0, 0.75*ncpu)`, PSI `<= 10/20/10`, CPU busy `< 85%`, no bench-lab process, no decrease in swap free; any anomaly fails closed (`pilot.py:561-577,588-633,657-694`). `runtime.host_load_policy` must equal `host_load_limits(cpu_count)` exactly (`gate.py:235-236`). | `warp-svc` (~37% memory), `cloudflared`, `s-ui` and other services run; ~1 GiB swap already used; available memory is far below 4 GiB: **not eligible as a quiet capture host**. |
| Privileges and tools | Gate capture/smoke must run as root (`euid 0`; CAP_NET_ADMIN and CAP_NET_RAW; `gate.py:1784,1919`). `ip`, `tcpdump` and `openssl` must be on PATH; `capture.tcpdump_bin` must be an existing file; `/var/run/netns` must exist; `/sys/class/net/<platform.ns_uplink>` must exist (`gate.py:1795-1801`). Python requirements are in `requirements.txt` (numpy, scipy, lightgbm, cryptography, scikit-learn; pin exact versions with `pip freeze` in the approved environment). | Missing: .NET SDK, `tcpdump`, `conntrack`, `pip3`, numpy, scipy, lightgbm, scikit-learn. Present: Python 3.14.4, `cryptography`, `ip`, `tc`, `openssl`, `nft`, `iptables`, `unshare`, `nsenter`, `ss`, curl/wget. |
| Routed topology | `path.kind = routed_external_peer`; `path.peer_host == path.target_host` must be a non-loopback IPv4; target TCP and UDP ports must differ (`gate.py:239-255`). `platform.gateway_ip` must be a non-loopback IPv4 inside the `prefix_len` subnet (`1..30`); `platform.ipv4_pool` must contain at least `normal.slots` unique non-loopback addresses in that subnet, not the gateway (`gate.py:200-224,328-329`). `peer.namespace` is `null` or a pre-created netns name not starting with `c1g-`; with `null`, `peer_host` must be a local IPv4 on the host (`gate.py:490-505,1804-1810`). Listener ports for S2/U2/target must be distinct. | A single VM network interface with existing WireGuard and Cloudflare WARP services; no isolated peer topology was created or tested. Do not alter existing host networking for this audit. |

`gate.py` paths below are relative to `eng/anti-detect-c1/c1/gate.py`; `pilot.py` paths are relative to `eng/anti-detect-c1/c1/pilot.py`.

## 2. E2 baseline and verdict (recorded over SSH, no capture performed)

Recorded 2027-01-01 16:25 UTC over SSH as an unprivileged sudo-capable user (`sudo -n true` passed; endpoint and observed hostname withheld from the repository): Ubuntu 26.04.1 LTS, x86_64, 2 vCPU, load average about 1.07/0.86/0.74, `MemTotal` 951 MiB, `MemAvailable` about 243 MiB, swap 2047 MiB with about 1006 MiB used; root filesystem 48 GiB total / 39 GiB available; `/tmp` tmpfs 476 MiB; existing root-owned directory under `/home/ubuntu` with a literal backslash name was not touched; no git checkout was present. `warp-svc` (about 37% memory), `cloudflared`, `s-ui`, snapd and other services were running. The harness rejects this host before any peer or capture starts: CPU count is below the hard minimum of 4, and total RAM is below the 4 GiB `MemAvailable` minimum. Changing the manifest to claim 4 CPUs or 4 GiB would be falsification and is forbidden. E2 is therefore used only for lightweight existing Python harness unit tests/evidence checks if resources and T2 coordination allow; it is not a C1 capture host. Lead was notified with the exact code lines and values.

## 3. Inputs a human lead must provide before smoke or capture

| Input | Required content and validation |
| --- | --- |
| Governing hashes | `governing.plan_v1_2_sha256` and `governing.c1_design_sha256` must equal the frozen constants in `c1/common.py`/`c1/gate.py`; `governing.preregistration_path` is a non-placeholder path and `governing.preregistration_sha256` is the 64-hex SHA-256 of the frozen pre-registration content in `RELEASE-GATE-PREREGISTRATION.md`. The lead owns the frozen copy and hash. |
| Evaluator freeze | `evaluator.commit` is the exact git SHA; `evaluator.files` freezes every `c1/**/*.py` file (hash + bytes), including all 15 critical files listed at `gate.py:72-76`. `verify_gate_code_freeze` rejects missing, extra, or modified files. `--code-root` must point at an LF-exact directory containing `c1/` at its root (here `eng/anti-detect-c1`). Any future edit to harness Python requires a fresh freeze. |
| S2 candidate artifacts | Built from the exact Lingran commit on Linux x86_64 by the release pipeline/lead and placed under `runtime.deploy_root` (example `/home/ubuntu/c1-release/`). Manifest needs `artifacts.candidates.S2.commit`, archive SHA-256, and a non-empty `binaries` table of relative path -> `{sha256, bytes}` for every executable/library used, including at least the client entrypoint and `peer.s2.server_binary`. Example launch command for this tree: `/home/ubuntu/c1-release/bin/lingran run --config /home/ubuntu/c1-release/config/s2-client.json --trust-root /home/ubuntu/c1-release/config/root.pem`; server binary is invoked by the harness as `Lingran.ServerHost serve --config <deploy>/<server_config> --allow-external-certificate-files` and token issuance as `Lingran.ServerHost token issue --store <token_store_dir> --label <token_label> --lifetime-days <n>` (`gate.py:1118,1290`). |
| U2 upstream artifacts | Official upstream `tsubasa-tun`/`yamabiko` Linux x64 binaries supplied by the lead under `deploy_root`; no upstream or driver binaries are committed to this repository and no upstream source is copied. Manifest needs `artifacts.candidates.U2` (commit, archive SHA-256, binaries) and `artifacts.upstream` (version, archive SHA-256, binaries including `peer.u2.server_binary` and any native libraries). Client launch command must reference generated `config/u2-yamabiko.toml` and use env reference `TSUBASA_PASSWORD: ENV:TSUBASA_PASSWORD`; server is invoked with `-mode server -listen ... -tun ... -tun-addr ... -fec -streams -transport udp` (`gate.py:1303-1304`). Verify the actual upstream asset CLI flags before freezing. |
| Fresh deploy layout | Use a fresh directory, for example `/home/ubuntu/c1-release/` (not `/tmp`), with a persistent filesystem, no `results/` yet, and none of the harness-generated paths existing: `peer.s2.server_config`, `client_config`, `root_cert`, `pki_dir`, `token_store_dir`, `peer.u2.client_config`. The harness writes these with exclusive creation and refuses reuse. Suggested: `bin/` for frozen binaries, `lib/` for native libraries, `config/` and `runtime/` as generated-path parents. |
| Roles / independence | `custodian`: non-placeholder `name`, `key_delivery` (out-of-band), `holds_labels_until_adjudication: true`; the custodian must be independent of S2 authors and the red team and holds the Fernet key (32-byte hex, injected only via `C1_CUSTODIAN_KEY_HEX`) and sealed labels until all submissions are locked. `red_team`: distinct non-placeholder `r1_name` and `r2_name`, `protocol_document_sha256` (64-hex SHA-256 of the frozen red-team protocol document), `independent_of_candidate_authors: true`, `blind_before_unblinding_attested: true`. R1 reproduces evaluator holdout scores, calibration scores, thresholds and metrics; R2 trains its own blind detector on D only, freezes and signs scores + calibration scores on B before unblinding. No placeholder or invented identity is accepted by `validate_gate_manifest` (`gate.py:452-468`). |
| Window and approval | `window_request` has `earliest_start_utc`, `latest_end_utc`, `max_duration_hours <= 168`; `approval_request` is only a four-field template (`schema=c1-release-gate-approval-v1`, `decision=APPROVE_C1_GATE_CAPTURE`, `gate_status=C1_GATE_CANDIDATE`, non-placeholder `scope`), never an approval. The release lead later issues a separate exact-hash approval JSON with `approved_manifest_sha256`, `granted_by`, `granted_at_utc`, matching `scope`, all five flags true (`host_exclusive_confirmed`, `no_gate_verdict_claim_acknowledged`, `frozen_artifacts_accepted`, `custodian_and_redteam_assignments_accepted`, `exact_manifest_only`), and `granted_window_utc` inside the request and current time (`gate.py:663-694`). Harness code never writes an approval. |

### Manifest field checklist (fail-closed values)

- `platform`: `os: "linux"`, `arch: "x86_64"`, real `hostname`, real `cpu_count >= 4`, actual `ns_uplink`, `prefix_len` 1..30, non-loopback `gateway_ip`, `ipv4_pool` length >= `normal.slots`.
- `runtime`: absolute non-`/tmp` `deploy_root`; `output_root` must equal `<deploy_root>/results`; `host_load_policy` exactly the JSON returned by `host_load_limits(cpu_count)`.
- `path`: `kind: "routed_external_peer"`, `peer_host == target_host` non-loopback IPv4, distinct `target_tcp_port` and `target_udp_port` in 1..65535.
- `candidates`: exactly `S2` and `U2`; absolute `launch_cmd[0]` under `deploy_root` and listed in that candidate frozen binaries; `proxy_host: "127.0.0.1"`; distinct `proxy_port`; `ready_timeout_s` 5..120; env literals non-placeholder or `ENV:NAME` references. S2 env must reference the issued token via `ENV:<token_env>`; U2 env must reference `ENV:<password_env>`.
- `capture`: `isolation: "per_session_netns"`, `vantage: "client_edge_macvlan"`, `snaplen: 96`, `orig_len_preserved: true`, `keep_audit_pcap: false`, `buffer_kib >= 4096`, `post_worker_drain_s: 0.5`, `bpf_template: "ip and host {client_ip} and host {peer_host}"`, `fresh_candidate_process_per_session: true`, `require_kernel_drops_zero: true`, `tail_gap_gate_condition: false`, `max_block_attempts` 2..5, absolute `tcpdump_bin`.
- `peer`: exactly `bind_host`, `namespace`, `s2`, `u2`; `bind_host` is `0.0.0.0` or a non-loopback IPv4. `s2` has exactly `server_binary`, `listener_port`, `server_config`, `client_config`, `root_cert`, `pki_dir`, `token_store_dir`, `token_label`, `token_lifetime_days`, `token_env`, `ready_timeout_s`; `u2` has exactly `server_binary`, `listener_port`, `client_config`, `password_env`, `tun_name`, `tun_addr`, `ready_timeout_s`. All generated paths are fresh relative paths distinct from frozen artifacts and each other; all listener ports are distinct. `gate.py:490-570`.
- `tunnel`: `candidates: ["S2","U2"]`, `workloads: ["W1",...,"W6"]`, `rounds: 15`, `per_cell_per_round` 4 (minimum tier) or 8 (target tier), integer `seed`.
- `normal`: `total` 30000 or 50000, `rounds: 15`, `observation_s: 30.0`, frozen five profiles in order, `slots` 1..64, integer `seed`, `rate_cap_version: "normal-shared-bucket-v2"`, exact frozen rate caps (web 0.35, streaming 0.45, bulk 0.40, conferencing 0.25, api 0.40 Mbit/s), `udp_port` equal to the target UDP port for generated configs.
- `budget`: `measured_profile_bytes` for five profiles (all > 0), `measured_tunnel_bytes` for W1..W6 (>= 0), `smoke_sessions_per_profile >= 3` measured (not guessed), `wire_overhead_factor` 1.0..1.25, `safety_headroom_fraction` 0.10..0.50, positive `hard_transfer_cap_bytes` and `hard_disk_cap_bytes` (fixture uses 128 GiB policy maximum; choose real caps), `disk_reserve_bytes`, `projected_disk_bytes_target >= 0`; target projection and required headroom must fit. Populate measured bytes from the smoke output, never invent them.
- `artifacts`: exactly `candidates` with `S2`/`U2` and `upstream`; each needs commit/version as applicable, 64-hex archive SHA-256, non-empty binaries table with per-binary 64-hex SHA-256 and non-negative integer bytes.
- `custodian`, `red_team`, `window_request`, `approval_request` as above. Unknown top-level keys and placeholder values are rejected recursively.

## 4. Ordered commands on a qualified authorized host

Run from a checkout of the exact commit with the LF-exact evaluator directory available. Install Python dependencies in an isolated environment and record `pip freeze` in the run record. Do not edit harness Python in this task; if the harness does not support the converged transport, see section 6.

```bash
cd /home/ubuntu/lingran/eng/anti-detect-c1
python3 -m venv /home/ubuntu/c1-venv
/home/ubuntu/c1-venv/bin/pip install -r requirements.txt
/home/ubuntu/c1-venv/bin/pip freeze > /home/ubuntu/c1-work/pip-freeze.txt
/home/ubuntu/c1-venv/bin/python -m unittest discover -s tests -v
```

1. **Smoke measurement (NOT_A_GATE, pre-freeze).** The draft must contain valid operational fields (`schema`, `mode`, `gate_status`, `run_id`, `governing`, `platform`, `runtime`, `path`, `candidates`, `capture`, `tunnel`, `normal`, `peer`, `evaluator`, `artifacts`); budget/roles/window/approval are intentionally not required for smoke, and included fields must not be placeholders. It still verifies the evaluator freeze, artifacts, host CPU/memory/load, and real peer processes. Run as root on the exclusive host, using a fresh output directory under `deploy_root` other than `results/`:

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate smoke \
  --manifest-draft /home/ubuntu/c1-work/manifest.smoke-draft.json \
  --deploy-root /home/ubuntu/c1-release \
  --out /home/ubuntu/c1-release/smoke-20270101-a \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --sessions-per-profile 3
```

Smoke runs 15 normal sessions (5 profiles x 3) and 12 tunnel sessions (S2/U2 x W1..W6 x 1) through the real routed/tcpdump path. Success writes `gate-smoke-measurements.json` with `gate_status=C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`; any failure writes `gate-smoke-error.json` with `final=false` and exits 2. Smoke is not a gate, cannot satisfy H1–H6/C1, and the output directory must not be reused or placed at `runtime.output_root`.

2. **Complete and freeze the full manifest.** Use the smoke `recommended_manifest_fields` (`measured_profile_bytes`, `measured_tunnel_bytes`, `smoke_sessions_per_profile`) plus chosen wire factor/headroom, real caps, real roles, independence attestations, window request, approval request template, and real artifacts. Recompute evaluator freeze over all `c1/**/*.py`. Then validate and hash:

```bash
sha256sum /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate validate --manifest /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate plan --manifest /home/ubuntu/c1-work/manifest.json --out /home/ubuntu/c1-work/plan-<run_id>
```

`validate` prints the deterministic projection (sessions, wire bytes, estimated pure observation hours); `plan` writes hashed schedules under a fresh plan directory. Do not reuse a plan directory or output root.

3. **Lead-issued approval.** The release lead reviews the exact manifest SHA-256 and issues the separate approval JSON described in section 3. This cannot be generated by an agent or by the harness.

4. **Host preflight** (root, current time inside the granted window):

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate preflight \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

Preflight checks approval hash/scope/flags/window, evaluator freeze, artifact hashes, real hostname/arch/cpu count, root privileges, baseline load/memory/disk, required tools, `/var/run/netns`, uplink, peer namespace/host IP, and that generated paths are absent. It fails closed if any check fails.

5. **Capture candidate** (root, exclusive host, inside granted window; do not run other tests or TUN/bench work concurrently):

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate run \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --plan-dir /home/ubuntu/c1-work/plan-<run_id> \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

Exit 0 writes a capture candidate (`capture-summary.json`, `capture-ledger.json`, `features/all.jsonl`) with `gate_status=C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT`. Any anomaly/failure writes a `final=false` summary and exits 2. Keep the raw results outside `tmp/` and never edit frozen evidence.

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

Package status is derived only from validated capture ledger/schedules/manifest/approval/code/artifacts and remains `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`; it is never a verdict. The evaluator trains with `python -m c1.cli train --dev D/features.jsonl --out <model-dir>` and scores blind B once with `python -m c1.cli evaluate ... --enforce-minima --gate-requested`; R1/R2 independent submissions and adjudication use the frozen handoff protocol (`HANDOFF-REDTEAM.md`, `python -m c1.cli adjudicate ...`). Custodian labels, calibration scores, independent R1 reproduction, blind R2 scoring/signing before unblinding, and independent review are all still required; none is supplied by this runbook.

## 5. Time and resource plan (honest)

- Target tier: 50,000 normal sessions and 1,440 tunnel sessions; minimum tier: 30,000 normal and 720 tunnel. Both require 15 rounds and the frozen per-workload observation durations.
- `_validate_budget` computes pure observation time: normal is `sum(ceil(round_count / slots) * 30 s)` across 15 rounds; tunnel is `sum(sessions_per_workload * max_observation_s(W))` with W1..W6 = 30, 120, 90, 30, 60, 90 s. At target tier this is **28 h tunnel** plus **13.125 h normal at 32 slots** (**6.625 h at 64 slots**) = **41.125 h** (or **34.625 h** at 64 slots) pure observation before setup, retries, peer startup and analysis. At minimum tier: **14 h tunnel** plus **7.875 h normal at 32 slots** (**4 h at 64 slots**) = **21.875 h** (or **18 h** at 64 slots). The approval window maximum is 168 h and must include setup plus any retries; the harness fails closed if capture exits the granted window.
- README resource plan: 4–8 vCPU / 16–32 GB RAM capture host, 8–16 vCPU / 32 GB RAM training host, isolated red-team VM, ~100 GB disk and ~100 GB transfer budget. The code hard minimum for smoke/capture is 4 vCPU and 4 GiB available memory, but full target capture and training need the larger host; a 4 vCPU/4 GiB host is not a promise of practical completion.
- E2 (2 vCPU, 951 MiB total RAM) cannot pass even the code hard minimum. Restarting/downscaling other services cannot add physical RAM or CPUs. A replacement/upgraded authorized Linux x86_64 host is required before any real C1 smoke or capture.

## 6. Harness and sample comparability gaps (read before claiming anything)

- **Current harness is not for the converged default transport.** `_generate_peer_assets` currently hardcodes S2 `quicStream.profile = "http3Exit"` with `lookProfile = "u2Look"` (`gate.py:1071-1088`), S2 readiness expects log tokens `http3Exit|alpn=h3` (`gate.py:1291-1296`), and S2 client config is the generated H3 client config. It has no `StreamCoreV1` (`tsns?`/ALPN `ts1-streamcore/1`) or T1 (`tlsTcpV1`, ALPN `ts1-tls-tcp/1`, TCP+TLS) configuration/readiness/worker path. Convergence on main makes StreamCoreV1 the UDP default and T1 the TCP fallback; therefore a gate run with this Python tree would only exercise the old H3/u2Look S2 candidate and must not be reported as StreamCoreV1/T1 evidence. Adapting the harness requires a task that permits `.py` changes: add profile-specific S2 config generation (streamCoreV1/tlsTcpV1), correct readiness/log and listener/TCP-UDP handling, worker/bootstrap adaptation, focused tests, and a fresh `evaluator.files` freeze. This branch was forbidden to edit `.py`/`.sh`, so that adaptation is intentionally not done here.
- **No old frozen Tsubasa samples are available.** `tmp/v1.0.0-run` reports, frozen packages and archives were lost in the disk-full rebuild; historical hashes such as `650bcc98`, `f955a02b`, `4fa40b8f` are provenance/VOID and cannot be re-used or compared as current measurements. This runbook does not reconstruct or overwrite them.
- **No C1/LightGBM/R1/R2 evidence was produced.** The E2 run was blocked before peer start. Offline C# tests and the local LegacyV0 probe cannot replace a routed C1 corpus, independent custodian/R1/R2, or statistical superiority. Even a completed gate candidate on this harness would need independent review, custodian operation, blind R1/R2, and the frozen plan criteria; no H1–H6, ARM64 parity, C1 PASS, or superiority over Tsubasa or commercial tools is claimed here.
- **Comparability with old Tsubasa samples cannot be asserted** for transport-shape/active-probe claims without re-running a fresh, pre-registered, same-host, same-workload analysis after the harness adaptation and re-freeze. Old E2-era candidates were run on different hosts/topologies and are not current main artifacts.

## 7. Related files

- [中文版运行手册](HOST-RUNBOOK-LINUX-X64.zh-CN.md)
- [C1 preregistration](RELEASE-GATE-PREREGISTRATION.md)
- [Red-team handoff procedure](HANDOFF-REDTEAM.md)
- [Implementation notes](NOTES.md)
- [English status page](../../docs/en/status.md) and [Chinese status page](../../docs/zh-CN/status.md)
- [Lingran.TlsTcp tests](../../tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs) and [StreamCore host tests](../../tests/Lingran.ServerHost.Tests/StreamCoreServerHostTests.cs)
