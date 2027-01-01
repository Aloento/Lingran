# C1 release-grade anti-detection gate preregistration (v1, offline; NOT RUN / NOT A VERDICT)

Status: **prepared offline, not approved, not executed**. This document is the pre-registration
contract for the release-grade C1 corpus/classifier/custodian/independent red-team gate. It
operationalises the controlling design and plan without changing any gate, threshold, workload,
sample minimum, split rule, classifier specification, or verdict rule.

**Lingran migration and hash notice (updated 2027-01-01):** this contract is integrated into the
Lingran/泠然 tree on main `d1c8dd63` (migration merge `280ea12f` of `v1/agent/anti-detect-c1-final`
@ `91330510`, orchestration `ee5d66eb`, merged through `fb053e27`). Independent review on
2026-12-31/2027-01-01 found blocking peer-lifecycle/readiness findings (B1, B2) and smoke cleanup
gating (A3); local branch `v1/agent/anti-detect-orch-fix` from main `d1c8dd63` fixes them with
regression tests. Old candidate, archive, binary, evaluator and prep-package hashes mentioned
below or in old tmp prep packages (for example `650bcc98`, `f955a02b`, `a99cd143`, `91330510`,
`ae4fd750`, and the entire `...prep-20261231/` package from branch `33737822`) are
**HISTORICAL / VOID** for the current Lingran freeze; old tmp frozen packages are read-only and
must not be modified or reused as current gate artifacts. A fresh Lingran evaluator freeze
(17 `c1/**/*.py` files + tree hash), artifacts and incomplete manifest drafts are prepared under
`tmp/v1.0.0-run/runs/lingran-anti-detect-c1-orch-prep-20270101/` (HEAD SHA, prep hashes and review
result are in the dated report under `tmp/v1.0.0-run/reports/`). The LF-exact
`lingran-c1-gate-eval-src.tar.gz` must be used as `--code-root`; the current candidate source
archive is byte-exact to committed git blobs with normalized modes (15 committed CRLF blobs; not a
code-root). The 192 CRLF-only variants and Windows modes caveat applies only to the older VOID
`...prep-20261231/` candidate archive. Only explicit upstream
comparison identifiers are retained (`tsubasa-tun`/`yamabiko`, `tsubasa_tun`, `TSUBASA_PASSWORD`
required by the official upstream binaries, `TSUBASA_U2_EVAL_ROOT`, `TSUBASA_upstreamSessionKey`,
`tsubasa-client`); harness-generated secrets use `LINGRAN_C1_TOKEN` and `LINGRAN_PILOT_TOKEN`.

- Governing plan v1.2: `anti-detect-eval-plan-v1.2.md`, SHA-256
  `fcdc8031dd613ffbcc766dfc81700fd4b6c2150d6ea0dd60ca03892d675f7344` (H1–H6, C1 thresholds).
- Governing C1 design: `anti-detect-eval-c1-design.md`, SHA-256
  `38388c0be0ba00210233297a4c73012f3d6d72f02164156c7d0cfaa93fc3933a`.
- Execution wrapper plan: `anti-detect-eval-c1-execution-plan-r2.md` (counts, budget, §4.1
  wrapper requirements, §5 parallel rules, §8 approval decisions).
- Implementation: Lingran branch `v1/agent/anti-detect-orch-fix` (from main `d1c8dd63`), `eng/anti-detect-c1/c1/gate.py`,
  `c1/package.py`, `c1/model.py`, `c1/custody.py`; this preregistration is itself hashed into
  the final manifest (`governing.preregistration_sha256`) from its committed Lingran blob.
- `NOT_A_GATE` / attempt4 distinction: the routed ARM64 resource pilot (attempt3, and any
  attempt4 harness branch `v1/agent/anti-detect-c1-attempt4` at `63f2a628`) is resource-only
  engineering evidence and can never count toward C1. Release-grade anti-detection conclusions
  require the H1–H6 and C1 evidence described in the governing plan, with H1–H6 rebound to a
  deterministic build of the final merged main candidate.

## 1. Frozen roles and independence (must be non-placeholder in the final manifest)

| Role | Requirement |
| --- | --- |
| Release lead | Owns the exact-hash approval; no approval file is written by harness code |
| Independent reviewer | Reviews code freeze, artifacts, capture ledger, packages, verdict |
| Evaluator / anti-detect owner | Captures corpus, extracts frozen features, trains/scores once, publishes evaluator holdout + calibration scores and metrics |
| Custodian | Independent of S2 authors and red team; holds Fernet key out-of-band and sealed labels; unseals only after all submissions are locked |
| R1 (reproduction) | Independent; reproduces evaluator holdout scores, calibration scores, thresholds and metrics from D, B, frozen model |
| R2 (blind detector) | Independent; trains own blind detector on D only; freezes and signs scores + calibration scores on B before unblinding |

All assignments, key delivery, independence attestation, R1/R2 names and red-team protocol document
hash are frozen in the manifest; no placeholder values are accepted by `validate_gate_manifest`.

## 2. Gate manifest schema (c1-release-gate-manifest-v1)

`c1.gate validate` enforces this schema fail-closed, including unknown top-level-key rejection
and recursive placeholder rejection:

- `schema`, `mode="gate_candidate"`, `gate_status="C1_GATE_CANDIDATE"`, unique route-safe
  `run_id`; governing plan/design/preregistration hashes.
- `platform`: Linux, normalized arch `x86_64` or `aarch64` (x86_64 x64 and ARM64 both
  supported by the wrapper), concrete RFC-1123 `hostname` (null/placeholder rejected with an
  explicit error; set the real Linux hostname then re-freeze), integer `cpu_count >= 4`,
  `ns_uplink`, `prefix_len`, non-loopback IPv4 `gateway_ip`, IPv4 `ipv4_pool` (unique, non-loopback, inside gateway subnet,
  excluding gateway; at least `normal.slots` addresses). No loopback/on-host path is accepted.
- `runtime`: absolute non-`/tmp` Linux `deploy_root`, `output_root == deploy_root + "/results"`,
  `host_load_policy == host_load_limits(cpu_count)` (frozen pilot thresholds, fail-closed).
- `path`: `routed_external_peer`; `peer_host == target_host`, external (non-loopback),
  TCP + UDP target ports. Single routed peer hosts the deterministic target and candidate
  endpoints; client namespaces capture at the client edge.
- `peer`: `bind_host` (external IPv4 or `0.0.0.0`), optional `namespace`, and exact `s2`/`u2`
  blocks. `s2` names the ServerHost binary (must be in `artifacts.candidates.S2.binaries`), a
  listener port distinct from target ports, fresh relative `server_config`, `client_config`,
  `root_cert`, `pki_dir`, `token_store_dir`, token label/lifetime, and `token_env`; `u2` names
  the `tsubasa-tun` binary (must be in `artifacts.upstream.binaries`), listener port,
  `client_config`, `password_env`, `tun_name`, `tun_addr`. Generated paths must be inside
  `deploy_root`, currently absent, distinct, and must not collide with frozen artifact binaries;
  candidate launch commands must reference the generated client config/trust root and `ENV:`
  references for token/password. At run time the gate generates ephemeral PKI/configs, issues a
  short-lived S2 token, generates a random U2 password, starts the target/S2/U2 peer processes
  (optionally inside `peer.namespace`), probes readiness, injects secrets only into fresh client
  environments, redacts peer logs, and stops/cleans generated files on failure or completion.
  With `peer.namespace` set, target TCP/UDP readiness probes execute inside that namespace through
  `ip netns exec <ns>`; with no namespace, preflight requires `peer_host` local on the capture
  host. Capture records live readiness before stopping the peer and treats stopped status
  (`ready=false`) as non-ready; success requires live readiness, all processes stopped and
  generated cleanup with no errors or residual paths. Session/cleanup/readiness/window anomalies
  write a `capture-summary.json` with `final=false` before raising.
  Harness-generated secret env names are `LINGRAN_C1_TOKEN` (S2 gate) and `LINGRAN_PILOT_TOKEN`
  (pilot); `TSUBASA_PASSWORD` remains only because the official upstream U2 binaries read it.
- `candidates`: exactly `S2` and `U2`; absolute `launch_cmd` under `deploy_root` whose
  entrypoint is listed in that candidate's frozen artifact binaries; proxy on `127.0.0.1`
  inside the session namespace; per-session fresh process; env values are literals (non-placeholder)
  or runtime `ENV:NAME` references so secrets are never stored in the manifest.
- `capture`: `per_session_netns`, `client_edge_macvlan`, `snaplen=96`,
  `orig_len_preserved=true`, `keep_audit_pcap=false`, `buffer_kib>=4096`,
  `post_worker_drain_s=0.5`, frozen IPv4 BPF template
  `ip and host {client_ip} and host {peer_host}`, `fresh_candidate_process_per_session=true`,
  `require_kernel_drops_zero=true`, `tail_gap_gate_condition=false`, `tcpdump_bin` absolute,
  `max_block_attempts` in 2..5.
- `tunnel`: candidates `[S2,U2]`, workloads `[W1,W2,W3,W4,W5,W6]` in frozen order,
  `rounds=15`, `per_cell_per_round=4` (minimum tier) or `8` (target tier), integer seed.
- `normal`: `total=30000` (minimum) or `50000` (target), `rounds=15`,
  `observation_s=30.0`, frozen five profiles in order, `slots` in 1..64,
  `rate_caps_mbps` exactly the frozen generator-v2 caps (web .35, streaming .45, bulk .40,
  conferencing .25, api .40 Mbit/s; mean .37, shared bidirectional bucket, 8,192 B burst) and
  `rate_cap_version="normal-shared-bucket-v2"`.
- `budget`: `measured_profile_bytes` (exactly five positive values),
  `measured_tunnel_bytes` (exactly W1..W6, non-negative), `smoke_sessions_per_profile >= 3`,
  `wire_overhead_factor` in 1.0..1.25, `safety_headroom_fraction` in 0.10..0.50,
  `hard_transfer_cap_bytes` and `hard_disk_cap_bytes` in (0, 128 GiB],
  `disk_reserve_bytes`, `projected_disk_bytes_target >= 0`.
- `evaluator`: commit SHA and `files` table freezing **every** `c1/**/*.py` file (hash+bytes),
  including 15 critical modules; verification fails on missing, extra or modified files.
- `custodian`, `red_team`: non-placeholder names/attestations, protocol document SHA-256,
  R1 != R2, independence flags true.
- `artifacts`: candidate S2/U2 commit + archive SHA-256 + non-empty binaries table (path,
  sha256, bytes); upstream version/archive/binaries; every binary and entrypoint is verified
  against `deploy_root` at preflight/capture/package verification.
- `window_request`: earliest start, latest end, max duration (<=168 h inclusive request;
  approval window must lie inside bounds and be <= max duration).
- `approval_request`: a non-null four-field request template required by manifest validation
  (`schema=c1-release-gate-approval-v1`, `decision=APPROVE_C1_GATE_CAPTURE`,
  `status=C1_GATE_CANDIDATE`, non-placeholder `scope`). Prep drafts contain this template; it is
  **not** an issued approval and has no manifest hash/approver/window/approval file.

### Exact-hash approval (lead-issued; never generated here)

Approval must be a separate JSON file with exact schema/decision/status, matching
`approved_manifest_sha256`, matching scope, nonempty `granted_by`/`granted_at_utc`, and all
flags `host_exclusive_confirmed`, `no_gate_verdict_claim_acknowledged`,
`frozen_artifacts_accepted`, `custodian_and_redteam_assignments_accepted`,
`exact_manifest_only` true; `granted_window_utc` must lie inside `window_request`, not exceed
`max_duration_hours`, be already granted and contain current time at capture preflight. Packaging
and post-run verification use `check_now=false` but require capture timestamps after
`granted_at_utc` and inside the granted window. Missing approval, wrong hash, wrong flag, expired
or future window all fail closed. **No A1 contact or gate run may occur before separate explicit
exact-hash lead GO.** A1 is currently exclusive to bench-a1.

## 3. Corpus, splits and execution protocol (unchanged gates)

- **Target tier:** 50,000 normal sessions = 30,000 train / 10,000 calibration / 10,000 holdout;
  1,440 tunnel sessions = 2 candidates x 6 workloads x (60 train + 60 holdout; 120 per cell).
- **Minimum tier:** 30,000 normal (18k/6k/6k); 720 tunnel (2x6x30 train+30 holdout; 60 per cell).
  Target or minimum must be fixed in the approved manifest SHA before any capture; any
  target/manifest change requires a new exact-hash approval. Mixed 4/8-per-cell and 30k/50k
  choices are structurally accepted but recorded as tier `minimum` by package validation.
- **Normal splits:** 15 capture rounds; whole-round clusters assigned chronologically by
  largest-remainder 60/20/20 (9 train, 3 calibration, 3 holdout rounds at 15); every session of a
  round shares one split; within-round shuffling only; no round crosses splits; per-profile
  split totals exactly proportional at 30k/50k.
- **Tunnel splits:** 15 rounds, `per_cell_per_round/2` train and holdout in every
  candidate/workload/round block, slot assignment shuffled with recorded seed; one anonymous
  CSPRNG train group per candidate/workload cell; mapping custodian-only.
- **IDs:** `sid-` + 128-bit CSPRNG hex; anonymous group IDs CSPRNG; schedules written once in the
  plan directory and hashed; package validation uses the stored schedules and rejects any row
  metadata, count, ordering, group, seed or parameter mismatch.
- **Capture order and concurrency:** tunnel rounds run serially in randomized block order;
  normal runs each whole round concurrently up to `normal.slots` sessions, barriers between rounds;
  each session gets a fresh netns + macvlan client interface + client-edge tcpdump + unique IP
  checked against concurrent reuse. A fresh candidate process runs per tunnel session; normal
  direct sessions do not involve a candidate. Background load is the concurrent normal rounds
  sharing the single normal corpus; no separate split observations; no holdout reuse.
- **Retry and validity:** whole-round retry only for infrastructure failure (namespace/netns setup,
  tcpdump, candidate launch readiness, worker infrastructure, pcap attribution/extraction, netns
  teardown, kernel drops), up to `max_block_attempts`. Workload-integrity failures (incomplete or
  timed-out worker, byte-integrity failure) are NOT retried and invalidate the capture. Slow valid
  sessions are never dropped/replaced. Any host-load anomaly invalidates the whole capture
  fail-closed. Tail gap (`captured != received - dropped`) is recorded descriptively per session
  and aggregate; zero kernel drops and clean BPF attribution are mandatory (consistent with
  attempt3's 0 kernel drops/clean attribution and 103/176 tail-gap diagnostic, which was not a gate).
- **Privacy:** tcpdump snaplen 96, orig_len preserved for wire length; PCAP deleted after shape
  extraction; features/raw-shape contain only allowlisted fields; no payload, addresses, SNI, ALPN,
  certificates or candidate identity in D/B. Windows prep cannot exercise Linux capture; its unit
  tests use synthetic ledgers only and never count as capture evidence.

## 4. Budget and resource/time projections

- **Pre-freeze measurement:** on the authorized Linux host, `python -m c1.gate smoke
  --manifest-draft <draft> --out <new-dir> --deploy-root <deploy> --code-root <eng/anti-detect-c1>`
  executes this measurement-only stage (NOT_A_GATE; never writes a manifest or approval). It uses
  the same per-session macvlan/tcpdump/candidate path and peer runtime as gate capture, requires
  Linux/root and a structurally valid draft (budget/roles/window may be absent, but operational
  platform/hostname/path/peer must be concrete; included drafts intentionally still fail until a
  human fills them), and runs at
  least 3 sessions per normal profile and 1 per candidate/workload cell. It writes
  `gate-smoke-measurements.json` only when every session succeeds, live peer readiness was true,
  peer cleanup reports zero errors/residual paths and host load stays clean; peer stop/cleanup
  errors write `gate-smoke-error.json` with `final=false` and no success measurement file.
  Populate a fresh full manifest with the recommended `measured_profile_bytes`,
  `measured_tunnel_bytes`, smoke count, `wire_overhead_factor` and `projected_disk_bytes_target`.
  Placeholders/guesses
  are rejected. `projected_disk_bytes_target` must come from a documented measured disk envelope
  (features/raw-shape/packages/models/logs + reserve) and include the headroom rule.
- **Code-enforced transfer math:** app bytes = sum over scheduled sessions (profile/workload
  count * measured bytes); wire = ceil((normal app + tunnel app) * factor); required cap =
  ceil(wire / (1 - headroom)); require wire <= hard_transfer_cap and required cap <= hard cap;
  minimum-corpus wire <= hard cap. Disk: projected disk <= hard_disk_cap and <= hard cap *
  (1 - headroom). Preflight also requires root free >= hard_disk_cap + disk_reserve and zero
  baseline host-load anomalies. Caps are policy-bounded at 128 GiB each; the plan target remains
  ~100 GB disk + ~100 GB transfer.
- **Reference projections** (execution-plan-r2): target normal app payload ~69.375 GB at
  1,387,500 B/session mean (min ~41.625 GB) plus ~4% wire (72.15/43.3 GB), plus tunnel payload;
  generator-v2 30 s loopback smoke measured 62.615 GB normal target. These are planning inputs
  only; the frozen manifest's measured values and code computation govern.
- **Wall-time lower bounds from this branch's code (round barriers; excludes setup/teardown,
  candidate launch, retries, host overhead):**

| Tier | Normal sessions | Tunnel | Normal round-barrier hours @16/18/24/32/64 slots | Tunnel max-observation hours |
| --- | ---: | ---: | --- | ---: |
| Target | 50,000 | 1,440 | 26.12 / 23.21 / 17.38 / 13.12 / 6.62 | 28.0 |
| Minimum | 30,000 | 720 | 15.62 / 14.00 / 10.50 / 7.88 / 4.00 | 14.0 |

  Target + tunnel max at 32 slots = **41.12 h** pure/max; minimum at 32 slots = **21.88 h**.
  Execution-plan local expected tunnel time is ~6.93 h target / 3.47 h min at loopback-like
  speeds, giving roughly **20.1 h / 11.4 h** at 32 slots plus overhead; actual routed-path
  session durations, startup and retry overhead must be measured on the authorized host before
  requesting a window (suggested minimum 48 h window for target at <=32 slots unless benchmark
  proves otherwise; `window_request.max_duration_hours` up to 168 h is structurally allowed).
- **Compute/storage guidance:** 4–8 vCPU / 16–32 GB capture host (RAM also holds feature rows:
  ~51.4k x 281 floats; existing Python in-memory builder may need ~1–2 GB+; verify with
  `smoke`/host measurement), 8–16 vCPU / 32 GB training host, isolated red-team VM; ~100 GB
  disk/transfer target; data on root filesystem not /tmp; preserve host for release gate only.
- **Anthropic/CI:** GitHub Actions is unsuitable for gate capture (design §10); do not run gate
  capture there. A1 requires explicit lead assignment after bench-a1 exclusivity ends.

## 5. Classifier, custodian and blind red-team protocol

1. **Custody build:** `c1.package build` validates capture and calls `custody.build_packages`
   with `encrypt=true`, gate status `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`, and runtime key
   `C1_CUSTODIAN_KEY_HEX` (32-byte hex, never written to files/logs/args). It produces D
   (normal train+calibration, tunnel train; binary label, opaque group, round, features only),
   B (opaque session_id + extractor metadata + features only; no labels/candidate/workload/
   profile/round/split), and Fernet-sealed custodian labels + train_group_map. Package attestation
   binds manifest, approval, capture summary/ledger/features/schedules, code freeze, artifacts,
   counts, tail-gap summary, custody manifest digest; separate `GATE-PACKAGE-MANIFEST.json`
   hashes every file. `c1.package verify` rechecks hashes, label-strip, encrypted sealed bundle,
   and with `--capture-dir` revalidates capture and decrypted label/candidate/train-group binding.
2. **Primary classifier (frozen):** LightGBM CPU deterministic, 24 candidates, 5 grouped CV folds
   by training round, selection mean grouped-CV binary logloss with lexicographic tie-break;
   train on D train only; thresholds calibrated on D normal calibration only at alpha 0.001 and
   0.010 (largest observed negative score with empirical FPR <= alpha; Fenwick recipe in model.py);
   primary gate eligibility requires LightGBM, 24 evals, requested/effective 5 folds, feature
   digest match, no eligibility failures. Score B once, persist holdout scores and calibration
   scores before unblinding; save model, meta and thresholds hash before scoring.
3. **Primary evaluation:** `c1.cli evaluate` writes `holdout-scores.jsonl` and now
   `calibration-scores.jsonl` (both only `session_id`/`score`), computes pooled equal-workload
   TPR, per-workload TPR + Clopper-Pearson 95% CI, realized normal-holdout FPR + CP 95% CI,
   Delta = TPR_U2 - TPR_S2 point/one-sided 95% CI/upper with 10,000 cluster-bootstrap replicates
   (rounds with replacement then sessions within round, stratified by normal group_id and
   candidate x workload; calibration thresholds recomputed every replicate). Primary criterion:
   one-sided 95% lower bound of Delta > 0 at both alpha 0.001 and 0.010. Status at this stage is
   `C1_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2` or `C1_NOT_PROVEN_*`, never a gate pass.
4. **Handoff:** `c1.package handoff` copies role-separated inputs and deliberately excludes
   `custodian-only/` and all keys. R1 gets D, B, frozen model and evaluator outputs; R2 gets D
   and B only. R1 independently reruns scoring and returns holdout + calibration score JSONL.
   R2 trains its own detector on D, calibrates on D, freezes model/thresholds/code/report and
   signs holdout + calibration scores before unblinding. `verify_redteam_submission` enforces
   exact session-ID sets, finite numeric scores, and `session_id`/`score`-only schema.
5. **Adjudication:** `c1.cli adjudicate` requires evaluator, R1 and R2 score + calibration-score
   files, model-meta primary eligibility, >=10,000 replicates, exact minima via custodian
   train_group_map, R1 score/threshold/calibration/metric reproduction (default tolerance 1e-9),
   all three sources passing Delta at both alphas. `adjudicate_redteam` returns
   `C1_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF` only if all hold; otherwise
   `C1_NOT_PROVEN_BLOCKED`. **No harness output is the final verdict**; lead/reviewer must sign.
6. **Overall v1.0.0 anti-detect verdict:** H1–H6 must be rebound to the final merged main
   deterministic build and pass as required by plan v1.2 (H6 informational/residual vs silent U1
   is required for SUPERIOR-ELIGIBLE per lead), C1 primary + R1/R2 clause must pass on this
   release-grade corpus, normal FPR and minima must be reported, and independent review signed.
   If R2 shows S2 TPR >= U2 TPR or any primary/R1/R2 condition fails, report NOT PROVEN/BLOCKED;
   no post-hoc threshold or holdout reuse is allowed.

## 6. Release freeze and execution checklist (all still pending unless stated)

- [x] Offline release wrapper code + tests integrated into Lingran main branch
  `v1/agent/anti-detect-orch-migrate` (local merge `280ea12f` of `91330510`; orchestration
  `ee5d66eb`); no product/main merge/push by this task.
- [x] Independent review of orchestration migration completed (`2027-01-01`, NEEDS); B1 capture
  live-readiness/cleanup fail-closed, B2 namespace target probes, A3 smoke cleanup gating and A1/A2
  report wording/native-caveat fixes prepared on local branch `v1/agent/anti-detect-orch-fix`
  from main `d1c8dd63` with new offline regression tests.
- [ ] Independent re-review/merge of the fixed Lingran release harness branch.
- [ ] Freeze final Lingran main candidate commit (`d1c8dd63` is main at fix start; it contains
  the full-repo Lingran rename plus later StreamCore product work; the migration archive at
  `33737822` predates those 107 product-file changes and is VOID) and produce deterministic
  Lingran C# builds; re-review the final merged build, record new archive/binary hashes. Pre-rename
  `f955a02b`/`c61def00` hashes in historical notes are **VOID** for this freeze. Plan/perform
  A1-native ARM64 rebuild where required (x64 local build alone is insufficient for ARM64 A1 claims).
- [ ] Assign exclusive authorized routed Linux host (not A1 until explicit grant), provision
  uplink/gateway/IP pool, `peer` block/concrete hostname/openssl, Linux root/CAP_NET_ADMIN/
  CAP_NET_RAW and TUN support for the peer-side U2 server, tcpdump/iproute2; validate macvlan/
  tcpdump/netns path and all six workloads + U2 tunnel path; run the Linux smoke measurement
  stage and record measured bytes, disk envelope and timings in a fresh manifest.
- [ ] Name custodian + R1/R2, obtain independence attestations and protocol document hash; verify
  pinned LightGBM/cryptography/scipy/numpy environment and real Fernet round-trip on host.
- [ ] Build final manifest from frozen main artifacts/code/prereg/assignments/host/budget/window;
  run `c1.gate validate` + offline `plan`; freeze manifest SHA + plan hashes; lead issues
  exact-hash approval for an exclusive window.
- [ ] Preflight + capture; validate host load zero anomalies/zero kernel drops/clean attribution;
  package build + independent package verify.
- [ ] Primary train/evaluate; freeze evaluator outputs; handoff; R1/R2 submissions locked and
  signed; custodian unblinds; adjudicate; lead/reviewer sign; rebind H1–H6 to final main build.

## 7. Known release blockers / gaps (honest, as of 2027-01-01)

1. **Linux capture path never executed.** The new macvlan/client-namespace/tcpdump/round-retry
   orchestrator plus peer target/S2/U2 startup, PKI/config/token generation, readiness probes
   (including `peer.namespace` `ip netns exec` target probes), capture live-readiness/cleanup
   gating, secret redaction and cleanup are offline-tested only (Windows, mocked lifecycle).
   Real routed-path smoke must validate macvlan
   driver/mode, gateway/ARP/reverse-path filtering, IPv4 pool size vs `normal.slots`, tcpdump
   permissions/drop counters/tail gap, namespace cleanup, candidate startup/ENV refs, concurrent
   load, netns teardown, and end-to-end W1–W6/U2 behavior before any gate GO.
2. **Dependencies not installed locally.** LightGBM and real `cryptography` are absent on this
   Windows prep host; tests use sklearn fallback (non-gate) and injected Fernet double. Pin exact
   versions (requirements.txt ranges) on the authorized host; real train/evaluate/adjudicate and
   real Fernet package round-trip still need host verification.
3. **Final Lingran candidate deployment artifacts not frozen for release gate.** Peer configs/PKI/token
   store are generated at runtime by `c1.gate`; candidate binaries/source archive and upstream
   binaries must be rebuilt/frozen from the final merged Lingran main. Old pre-rename artifacts
   and hashes (`c61def00`, `f955a02b`, `a99cd143`, old tmp archives) are **HISTORICAL / VOID**
   for this freeze. Release gate needs new Lingran deterministic builds, target peer deployment,
   official upstream Linux assets and ARM64-native rebuild plan executed; token issuance/ENV
   secret handling must be validated on the target host. A1 is currently reserved for
   perf/bench-a1; no contact/run.
4. **People/process not in place.** Custodian and independent R1/R2 are not named; protocol doc
   hash/attestations and lead exact-hash approval do not exist yet. No approval file may be
   written before those.
5. **Superiority evidence beyond current gates is incomplete:** historical H1–H4 were tied to
   pre-rename `4fa40b8f`; historical H5 x64 passed at `650bcc98` and ARM64 parity PASS was
   non-gate; H1–H6 are all UNBOUND on the current Lingran build and must be re-run/signed.
   H6 (vs silent U1) is unrun; C1 full gate and independent blind red-team are not run. C1 corpus/classifier/custodian/red-team code is now offline release-grade, but until
   capture + evaluation + R1/R2 + H1–H6 rebind pass, overall status remains
   **SUPERIOR-ELIGIBLE / NOT PROVEN** (and `NO-GO` is not an endpoint).
6. **Resource budget still an estimate:** ~100 GB transfer/disk target is policy cap <=128 GiB;
   actual projections must be measured in smoke; target 32-slot wall time is ~20–41 h pure/max
   plus overhead; fewer slots or 16-slot setup pushes past 48 h. Window max <=168 h is structural
   only, not a recommendation; verify host availability and retry overhead.
