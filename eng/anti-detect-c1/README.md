# C1 anti-detect evaluation harness (implementation preparation only)

**Status: C1 IMPLEMENTATION PREPARATION + LOW-SPEC SMOKE MEASUREMENT + CI-SMALL PROFILE CODE (NO CI-SMALL RUN) — NOT A FULL C1 GATE CLAIM.**
R4 (branch `v1/agent/anti-detect-r4`, merged to main `89e235a0`) added an explicit top-level `evaluation_profile: low-spec` and adapted the S2 gate driver to the converged default `StreamCoreV1` shared UDP listener with T1/TLS-TCP fallback (`quicStream.profile: streamCoreV1`, `tcpFallback: true`). A real Linux x86_64 low-spec smoke run completed **27/27 sessions** (15 normal + 12 tunnel; S2 with StreamCoreV1/T1 fallback and official upstream U2 v314.03) and wrote `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` (manifest draft SHA-256 `2df6355e6d255be169d36bdc87cdff2419fa03124775d7e34d8711605d7cc508`). Full values, host observations and limits are in [HOST-RUNBOOK-LINUX-X64.md](HOST-RUNBOOK-LINUX-X64.md) / [中文运行手册](HOST-RUNBOOK-LINUX-X64.zh-CN.md). This is measurement-only, not original C1, not a gate, and no approval, custodian, R1/R2, LightGBM training, full 30k/50k corpus or frozen package exists.

**CI-small profile note (2027-01-01, branch `v1/agent/anti-detect-ci-small`, based on main `89e235a0`):** this branch adds an explicit third profile `evaluation_profile: ci-small` (3,000 normal sessions = five profiles x 600 with whole-round 1,800/600/600 train/calibration/holdout split; 360 tunnel sessions = S2/U2 x W1-W6 x 15 train + 15 holdout per cell; alpha grid 5%/10%). It keeps the original profile default `standard` and the R4 `low-spec` profile unchanged, keeps real routed peer/TUN capture, 281 features and LightGBM primary (24 evaluations x 5 grouped folds), 10,000-replicate cluster bootstrap, custodian sealing and independent R1/R2, and uses distinct labels `C1_CI_SMALL_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT`, `C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`, `C1_CI_SMALL_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`, `C1_CI_SMALL_PACKAGE_AWAIT_REDTEAM_NOT_ORIGINAL_C1`, model/evaluation `C1_CI_SMALL_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2` / `C1_CI_SMALL_NOT_PROVEN_*`, and adjudication `C1_CI_SMALL_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF` / `C1_CI_SMALL_NOT_PROVEN_BLOCKED`. **No real ci-small smoke, capture, package, model training, custodian operation, R1/R2 run or verdict exists on this branch; only offline tests and unexecuted preregistration/runbook templates.** See the paired documentation pages [English ci-small preregistration and runbook](../../docs/en/anti-detect-ci-small.md) / [中文](../../docs/zh-CN/anti-detect-ci-small.md). ci-small results are never original C1 or low-spec original-corpus results.
Origin note: migrated to the Lingran/泠然 tree on main `a882e873` via `280ea12f` (`v1/agent/anti-detect-c1-final` @ `91330510`) plus orchestration `ee5d66eb`. Earlier `tmp/v1.0.0-run` reports, prep archives and frozen packages were lost in the disk-full rebuild and are historical/VOID; do not expect them on disk. Prior generator v2 branch was based on reviewed `7a427072`.

**R3/R4 convergence-surface note (2027-01-01):** R3 C# tests (commit `21dc410e`, cherry-picked into R4 as `7da78a36`) pin T1 active-probe behavior (`tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs`: plaintext HTTP, TLS 1.2-only, wrong ALPN, malformed TS1Q vs wrong bearer, TS1Q replay, bearer reuse) and StreamCoreV1 malformed/foreign UDP datagram handling with a surviving valid portable TLS 1.3 + TS1Q session (`StreamCoreServerHostTests`). Results: `Lingran.TlsTcp.Tests` 47/47, `Lingran.StreamCore.Security.Tests` 90/90, `StreamCoreServerHostTests` 15/15; local loopback checks only.
R4 adds the explicit `evaluation_profile` (`standard`, the default when omitted, or `low-spec`) with distinct honest output status tags, and adapts S2 assets/readiness to the converged default: `quicStream.profile: streamCoreV1`, `tcpFallback: true` (StreamCoreV1 shared UDP + T1/TLS-TCP fallback on the same port), a distinct automated top-level cover listener port, readiness log markers for both carriers, and UDP plus TCP port-bound checks in the peer namespace. `host_load_limits(ncpu, profile)` / baseline/phase checks apply the profile thresholds; standard retains 4+ vCPU, 4 GiB `MemAvailable` and 25 GiB root reserve, while low-spec requires 2+ vCPU, 1 GiB `MemAvailable`, 8 GiB root reserve and 10 GiB root free at smoke start with the same PSI/load/CPU-busy/swap/bench-lab fail-closed rules. Real low-spec smoke on a 4 vCPU / ~7.7 GiB available / ~58 GiB free Linux x86_64 host passed 27/27 sessions with 70 clean load samples and wrote `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`; the first two attempts exposed and fixed a cover-listener/T1 TCP-port collision and an invalid macvlan session tag. Python suite on R4 (final state): **92 tests in 131.494 s, OK (skipped=3)**, including focused peer-asset/readiness/retry tests after the final cover-port/tag fixes. The earlier E2 host (2 vCPU, 951 MiB total RAM) is below even the low-spec memory minimum and was not used for capture. Low-spec labels/statuses (`C1_LOW_SPEC_*`) must never be presented as original C1, a full gate capture or a verdict; no C1, H1–H6, ARM64 or superiority claim is made. See the [runbooks](HOST-RUNBOOK-LINUX-X64.md) for prerequisites, lead/custodian/R1/R2 inputs, commands, time estimates and remaining gaps.

**Rename / hash notice:** historical hashes, archive names and candidate commits mentioned below (for example `650bcc98`, `f955a02b`, `4fa40b8f`, and pre-rename win-x64/ARM64 tmp archives) are **HISTORICAL / VOID** for the current Lingran freeze and must not be used as current gate artifacts or evidence. Earlier `tmp/v1.0.0-run` reports, prep archives and frozen packages were lost in the disk-full rebuild; references to them are historical only. Upstream comparison references retained only where required: official `tsubasa-tun`/`yamabiko` assets and `tsubasa_tun` artifact keys, `TSUBASA_PASSWORD` (the official upstream binaries read this environment variable), `TSUBASA_U2_EVAL_ROOT`, `TSUBASA_upstreamSessionKey`, and `tsubasa-client`.
**Historical rebuild audit note (2027-01-01, branch `v1/agent/anti-detect`, superseded by the R3/R4 note above):** on that branch the Python fast suite ran 85 tests in 139.197 s, OK (skipped=3), and the Windows x64 native LegacyV0 default-profile loopback probe passed 2/2 tests with pinned MsQuic 2.6.5 (see `docs/en/status.md` and `docs/zh-CN/status.md`). That probe only reproduces the documented LegacyV0 public oracles; it is not `http3Exit`/`u2Look`, H5/H6, C1 or superiority evidence. H1–H6 remain UNBOUND and no approved full C1 capture, approval, model, R1/R2 or frozen package exists. The branch fixed gate whole-block retry artifact isolation and pre-capture structural schedule validation, made `campaign-manifest.example.json` an explicit NON-GATE template, and deleted the dead `anti-detect-h5-linux.yml` workflow pinned to VOID `650bcc98`. Any future gate manifest must re-freeze `evaluator.files` over the final `c1/**/*.py`.

Controlling design: `tmp/v1.0.0-run/reports/anti-detect-eval-c1-design.md` SHA-256
`38388c0be0ba00210233297a4c73012f3d6d72f02164156c7d0cfaa93fc3933a`; plan v1.2
`fcdc8031dd613ffbcc766dfc81700fd4b6c2150d6ea0dd60ca03892d675f7344`.
Gate text, thresholds (0.1% and 1% FPR, one-sided 95% bootstrap lower bound > 0 at both,
independent R1/R2 blind red team), workloads, sample minima and verdict rule are unchanged.
The explicit ci-small profile is a separate reduced statistical profile (5%/10% alpha grid,
3,000 normal + 360 tunnel, distinct `C1_CI_SMALL_*` labels); it does not change standard or
low-spec thresholds or produce evidence by itself.
No A1 contact; no production files modified; this harness lives under `eng/anti-detect-c1/`.

Every dry-run artifact here carries `gate_status=NOT_A_GATE` and prefix
`pilot-nongate`. Synthetic mechanics traces and loopback direct-target smoke tests are
engineering checks only. They can never satisfy, weaken, replace, or count toward C1.

## Files

| Path | Purpose |
| --- | --- |
| `c1/common.py` | Frozen workload definitions, alpha grid, non-gate marker helpers, hashing/JSONL, incremental `JsonlStreamWriter` |
| `c1/features.py` | Fixed 281-dimensional packet-shape feature extractor; raw-shape and feature allowlists |
| `c1/target.py` | Deterministic synthetic TCP echo/download/sink target and UDP echo target |
| `c1/workloads.py` | W1–W6 generator with rate caps, byte-integrity SHA-256 checks, SOCKS5/direct adapters |
| `c1/workloads.py` (`SessionTokenBucket`) | Generator v2 session-level shared bidirectional token bucket (rate, 8192-byte initial burst, deadline-aware non-consuming denial, tx/rx accounting) |
| `c1/normal.py` | Five synthetic normal profiles (web, streaming, bulk, conferencing, api); generator v2 shares one bucket per session across all flows and both directions |
| `c1/capture.py` | tcpdump snaplen-96 wrapper and pure-Python classic-PCAP shape extractor |
| `c1/schedule.py` | Seeded block schedules, CSPRNG session/group IDs, split assignment, minima check |
| `c1/custody.py` | Development D / blind B packages, label-strip check, Fernet custodian-only labels bundle + decryption |
| `c1/model.py` | Primary LightGBM trainer, grouped CV, calibration, sealed scoring, cluster bootstrap, fail-closed R1/R2 adjudication |
| `c1/campaign.py` | Campaign manifest planning; NON-GATE-only Linux tcpdump tunnel/normal mechanics with streaming feature output |
| `c1/pilot.py` | R2 §2.4 routed ARM64 resource-only pilot (NON-GATE): manifest/approval gating, ephemeral netns/veth topology, per-session tcpdump capture, TCP/QUIC header observations, host load recording, R2 projection math |
| `c1/mechanics.py` | NON-GATE synthetic mechanics dry-run + synthetic resource extrapolation |
| `c1/smoke.py` | NON-GATE loopback direct-target smoke for all workloads and normal profiles |
| `c1/cli.py` | train / evaluate / adjudicate command wrappers (custodian key via env) |
| `c1/gate.py` | Release-grade gate manifest/approval/planning/preflight, peer runtime (PKI/config/token, target/S2/U2 startup; converged StreamCoreV1/T1 S2 config + cover listener port + readiness logs and UDP/TCP bound checks, cleanup), Linux routed capture (per-session macvlan client namespaces, client-edge tcpdump, fresh tunnel candidate process per session, whole-block infrastructure retry, host-load monitor, capture ledger) and Linux smoke measurement; explicit standard/low-spec/ci-small profile tags; never writes approvals/verdicts |
| `c1/package.py` | Release-grade capture validation, encrypted D/B/custodian package build + attestation, package verification, role-separated blind red-team handoff, score-submission ID validation |
| `tests/test_c1.py` | Unit/regression tests; slow local workload/mechanics tests gated by `C1_SLOW_TESTS=1` |
| `tests/test_generator_v2.py` | Generator v2 unit tests (frozen caps, bucket bounds/deadline, campaign manifest cap validation, NON-GATE example-manifest planning regression) and short local all-profile mechanics tests |
| `tests/test_pilot.py` | Unit tests for pilot manifest/approval gating, counts, envelopes, projection pass/fail-closed rules, PCAP TCP/QUIC observations and U2 config (no capture) |
| `tests/test_gate_release.py` | Offline tests for release gate manifest/approval rejection, budget/headroom projections, schedules, freeze/artifact checks, block retry, capture ledger validation, peer runtime/namespace probes, `run_gate_capture` peer lifecycle success/failure, fail-closed summaries, attempt-scoped retry artifacts and pre-capture schedule validation, smoke cleanup gating, custody privacy/label binding, calibration-score emission, R1/R2 handoff/submission checks |
| `requirements.txt` | Python dependencies (LightGBM + cryptography are required for gate mode) |
| `campaign-manifest.example.json` | Non-secret NON-GATE `c1.campaign` template (not the release-gate manifest schema; contains no approval or gate fields) |
| `HOST-RUNBOOK-LINUX-X64.md` / `HOST-RUNBOOK-LINUX-X64.zh-CN.md` | Bilingual executable C1 host runbook and R4 low-spec evidence: standard/low-spec hard host gates, required lead/custodian/R1/R2 inputs, exact command order, time projections, real smoke measurements, remaining gaps (NOT_A_GATE) |
| `docs/en/anti-detect-ci-small.md` / `docs/zh-CN/anti-detect-ci-small.md` | Paired ci-small documentation only (no new markdown under `eng/`): unfrozen preregistration template (reduced 3,000/360 corpus, 5%/10% alpha grid, 10,000-replicate bootstrap, custody/R1/R2 roles, lead approval, freeze checklist) plus executable host runbook/checklist (profile contract/labels, manual inputs, host/time/budget planning, smoke → freeze → approval → capture → package → LightGBM → R1/R2 adjudication commands and cleanup; unexecuted, NOT original C1) |

## Implementation details frozen in code

- **Feature vector**: 281 numeric features, order and digest in `FEATURE_NAMES` /
  `FEATURE_NAMES_SHA256`; no address/port/SNI/ALPN/payload/certificate fields.
  Raw shape rows must have exactly the six allowlisted keys.
- **Window interpretation (lead-frozen 2026-12-30, no threshold change)**: the feature window is
  each workload's full declared observation duration from the frozen table, not a blanket 30 s:
  W1 30 s, W2 120 s, W3 90 s, W4 30 s, W5 60 s, W6 90 s (`feature_window_us_for_workload`).
  W6 is never truncated at 30 s: it includes the 30 s idle and the second 512 KiB resume.
  Campaign capture passes the per-workload window explicitly, and synthetic mechanics dry-runs
  use the same table. Direct calls to `extract_feature_dict`/`extract_raw_file` must pass
  `window_us=feature_window_us_for_workload(workload_id)` (the low-level default remains 30 s).
- **Rate-cap interpretation (lead-frozen 2026-12-30, no threshold change)**: per-session offered
  caps as generated: W2 aggregate 2 Mbit/s shared up+down; W3 shared 4 Mbit/s offered cap;
  W4 2 Mbit/s each direction = 4 Mbit/s total; W5 aggregate 4 Mbit/s shared across 8 concurrent
  flows; W6 shared 4 Mbit/s sequential. W1 is idle; W4 payload is 29 s at 2 Mbit/s per direction
  (7,250,000 bytes each way) to fit the 30 s cap.
- **W3 exact workload**: one connection, non-echoing sink upload of 1 MiB followed sequentially by
  a 1 MiB download using the target `S` (sink) and `D` (download) commands. Realized payload is
  exactly 1,048,576 bytes sent and 1,048,576 bytes received (the earlier echo-based 3 MiB total
  deviation is removed; no design amendment needed).
- **Tunnel scheduling**: defaults `rounds=15, per_cell_per_round=8` give 4 train + 4 holdout per
  candidate/workload/round = 60 train + 60 holdout per candidate/workload (1,440 tunnel sessions).
  The train/holdout slot assignment is randomly shuffled within every candidate/workload/round
  block using the recorded seed (not fixed first-half/second-half); candidate order is shuffled per
  slot. `per_cell_per_round=4` gives minimum 30 + 30.
- **Session/group IDs**: session IDs are `sid-` + 128-bit CSPRNG hex; group IDs are CSPRNG tokens.
  They are not derived from run_id/candidate/workload/round/slot and cannot be recovered by
  enumerating schedule fields written in PLAN.json. Tunnel train groups are one anonymous CSPRNG
  group per (candidate, workload) cell (12 groups at defaults, each 60 train sessions); the
  mapping remains custodian-only in the sealed bundle.
- **Normal scheduling**: normal target 50,000 (30k train / 10k calibration / 10k holdout), minimum
  30k / 6k holdout. Splits are **chronologically blocked whole-round clusters**: rounds 0..8
  train, 9..11 calibration, 12..14 holdout (15 rounds), and every profile/round cluster lies wholly
  in that split, so no round appears in more than one split. The executable schedule emits whole
  rounds contiguously in order (0..14), shuffling only within each round block; there are exactly
  two split transitions (train->calibration->holdout) in capture order. Both runners call the
  shared `execution_order` helper (sort by `(round, order_in_block)`), so both preserve this
  contiguity even if the on-disk list is reordered. Per-profile counts are exactly 6,000/2,000/2,000 at target
  (18,000/6,000/6,000 total at minimum). Bootstrap strata remain normal profile group -> round ->
  sessions, consistent with whole-round clusters.
- **Custody**: D rows carry binary label, split, anonymized group_id, round and features (no
  candidate/workload/profile identity). B rows carry exactly session_id + extractor metadata +
  features. Custodian-only sealed payload holds both labels and `train_group_map`
  (anonymous train group_id -> candidate/workload) outside D/B; the map is never exposed in
  D, B, or PLAN.json. Gate-status packages require
  `encrypt=True` and a 32-byte hex key (Fernet); sealed bundles contain no plaintext `data`. The
  CLI `evaluate`/`adjudicate` commands decrypt in memory using environment variable
  `C1_CUSTODIAN_KEY_HEX`; keys are never written to artifacts or logs. Missing cryptography/key or
  a wrong key fails closed. Local prep host originally lacked `cryptography`; its real Fernet
  round-trip was verified with a temporary install, and unit tests also use an injected Fernet
  test double.
- **Primary classifier**: LightGBM CPU deterministic seed with predeclared search space (24
  candidates, 5 grouped-CV folds by training round, selection = mean grouped-CV binary logloss,
  tie-break lexicographic). `gate_eligible` requires primary LightGBM, exactly 24 search evals,
  requested 5 folds, effective 5 folds (>=5 distinct training rounds), feature schema match, and
  no gate-eligibility failures; all are recorded in `model-meta.json`. Threshold recipe: largest
  observed calibration-negative score whose empirical FPR is <= alpha (if zero negatives are
  allowed, nextafter(max_negative, +inf)); common threshold applied to all candidates. Bootstrap:
  10,000 cluster replicates, resample rounds with replacement then sessions within round,
  stratified by normal group_id and candidate x workload, recomputing calibration thresholds each
  replicate from resampled calibration negatives; lower bound = 5th percentile of Delta.
- **Primary gate status**: `--gate-requested` refuses fallback models, nonconforming folds/search,
  missing minima and <10,000 replicates. If the primary criterion is not met, it reports
  `C1_NOT_PROVEN_PRIMARY_CRITERION_NOT_MET` (NOT PROVEN/BLOCKED), never an await-R1/R2 status.
- **R1/R2 adjudication**: every source (evaluator, R1, R2) must supply `calibration_scores` for
  all D calibration session IDs; fixed-threshold-only bootstrap intervals are refused. Supplied
  thresholds are optional cross-checks and must match thresholds recomputed from calibration
  scores. R1 reproduction checks holdout scores, thresholds, calibration scores, pooled/per-workload
  TPR, TPR Clopper-Pearson CIs, realized normal FPR + CP CIs and Delta point/lower/upper; any
  mismatch blocks. `adjudicate_redteam` enforces at least 10,000 cluster-bootstrap replicates by
  default and raises `C1Error` below that; the explicit `allow_small_nongate=True` Python-only
  engineering path can never claim the gate clause (it forces `bootstrap_replicates_sufficient=false`,
  a readiness failure, and `C1_NOT_PROVEN_BLOCKED`, never an await/AWAIT status). Gate clause
  support also requires `--model-meta <model-dir/model-meta.json>` proving frozen model eligibility
  and matching thresholds, **all** C1 minima via the custodian payload: D-side counts for normal
  train/calibration/holdout and tunnel holdout, and train minima checked per candidate/workload
  using `train_group_map` (exactly 12 mapped train groups, one per S2/U2 x W1-W6 cell, each cell
  n>=30 and balanced counts across cells; total train 720 at target, 360 minimum), and all three
  sources passing Delta at both alphas; missing maps/unbalanced counts fail closed with explicit
  readiness failures. This is an attestation over supplied custodian bundles, not independent
  verification of raw captures.
  Lead/reviewer still sign the final verdict; no helper output is a gate claim.

## Local commands (NON-GATE)

Run from `eng/anti-detect-c1` on Windows/Linux:

    python -m unittest discover -s tests -v
    C1_SLOW_TESTS=1 python -m unittest discover -s tests -v
    python -m c1.smoke --out <dir> --normal-duration-s 2
    python -m c1.mechanics --out <dir> --scenario positive_control --rounds 8 --per-cell-per-round 2 --normal-total 600 --replicates 500 --search-evals 8 --tag pilot-nongate
    python -m c1.mechanics --out <dir> --scenario null_control   (same flags)
    python -m c1.campaign plan --manifest <manifest.json> --out <plan-dir>
    python -m c1.cli train --dev <D/features.jsonl> --out <model-dir> --search-evals 24
    C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli evaluate --model-dir <model-dir> --dev <D/features.jsonl> --blind <B/features.jsonl> --custodian-labels <custodian-only/holdout-labels.sealed.json> --out <eval-dir> --replicates 10000 --enforce-minima --gate-requested
    C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli adjudicate --dev <D/features.jsonl> --custodian-labels <...> --sources-json <sources.json> --model-meta <model-dir/model-meta.json> --out <adjudication.json>
    # Explicit ci-small profile (separate reduced evaluation, never original C1):
    python -m c1.cli train --dev <D/features.jsonl> --out <model-dir> --search-evals 24 --n-folds 5 --evaluation-profile ci-small
    C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli evaluate --model-dir <model-dir> --dev <D/features.jsonl> --blind <B/features.jsonl> --custodian-labels <custodian-only/holdout-labels.sealed.json> --out <eval-dir> --replicates 10000 --enforce-minima --gate-requested --evaluation-profile ci-small
    C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli adjudicate --dev <D/features.jsonl> --custodian-labels <...> --sources-json <sources.json> --model-meta <model-dir/model-meta.json> --replicates 10000 --evaluation-profile ci-small --out <adjudication.json>

The local prep host has no LightGBM; mechanics dry-runs use
`sklearn_hist_gbdt_nongate_fallback` (`gate_eligible=false`). Custodian encryption/decryption
works with real `cryptography`; keep the key in the environment only and never in files or
evidence.

## Capture runners — NON-GATE ONLY and fail closed on gate-like manifests

    python -m c1.campaign plan --manifest <manifest.json> --out <plan-dir>
    python -m c1.campaign run-tunnel --manifest <manifest.json> --out <capture-tunnel> --plan-dir <plan-dir>
    python -m c1.campaign run-normal --manifest <manifest.json> --out <capture-normal> --plan-dir <plan-dir>

The capture runners require Linux/POSIX, tcpdump (root or passwordless sudo), a routed capture
host/interface, and a per-session BPF filter. They currently accept only `mode=non_gate`,
`gate_status=NOT_A_GATE` and no `capture.isolation` declaration; any `gate_candidate` mode,
gate-like status, or declared isolation fails closed before an output directory is created.
Output progress/session/result labels are always hard-coded `NOT_A_GATE`, never copied from the
manifest. The normal runner is sequential synthetic templates without concurrent background
profiles or per-session namespaces, so gate capture is intentionally blocked until the approved
gate orchestration is validated on the Linux testbed and an exact-hash approval is issued.

## Release-grade gate candidate path (offline planning + low-spec Linux smoke validated; NO full gate capture)

The release wrapper is separate from the non-gate runners and preserves every frozen gate,
threshold, workload, split and sample count. It requires a lead-issued exact-hash approval and
refuses placeholders, loopback/on-host paths, unverified artifacts/code, over-budget projections,
non-frozen rate caps, insufficient slots/pool, and any host-load anomaly.

`evaluation_profile` is optional at the manifest/smoke top level: omitted means `standard`;
`low-spec` is an explicit reduced-resource profile (2+ vCPU, 1 GiB `MemAvailable`, 8 GiB root
reserve, 10 GiB smoke start free) with distinct non-original-C1 outputs:
`C1_LOW_SPEC_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` for plans,
`C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` for smoke and
`C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1` for capture/package records, plus a profile notice;
unknown profiles fail closed. `runtime.host_load_policy` must exactly match
`host_load_limits(cpu_count, profile)`. Standard output labels and thresholds are unchanged. The R4
real smoke ran with this profile on Linux x86_64: 27/27 sessions, 70 clean samples, manifest draft
SHA-256 `2df6355e6d255be169d36bdc87cdff2419fa03124775d7e34d8711605d7cc508`; see the runbook for
measured bytes, host values and honest limits (smoke only, never original C1 or a gate).

The explicit `ci-small` profile (third choice alongside `standard` and `low-spec`) is a separate
reduced statistical evaluation: exactly 3,000 normal sessions (five profiles x 600; whole-round
1,800/600/600 train/calibration/holdout split) and 360 tunnel sessions (15 rounds x 2 per cell per
round, giving 15 train + 15 holdout per S2/U2 x W1-W6 cell), calibration alpha grid 5%/10%
(`0.050`/`0.100` threshold keys), same reduced host floors as low-spec, and distinct labels:
`C1_CI_SMALL_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT`,
`C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`,
`C1_CI_SMALL_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`,
`C1_CI_SMALL_PACKAGE_AWAIT_REDTEAM_NOT_ORIGINAL_C1`, plus model/evaluation statuses prefixed
`C1_CI_SMALL_`. `normal.total` must be exactly 3000, rounds 15, `per_cell_per_round` exactly 2;
wrong counts, wrong alpha grid/model profile, mismatched plan/capture/package labels or unknown
profiles fail closed. `profile_minima`, `profile_alpha_grid` and `normalize_evaluation_profile`
centralize these rules; standard and low-spec minima, 0.1%/1% grid and legacy adjudication statuses
are unchanged. **No real ci-small smoke, capture, package, model, custodian, R1/R2 or verdict has
been run; there is no ci-small evidence on this branch, and its outputs must never be reported as
original C1.** The unexecuted paired documentation [English ci-small preregistration and runbook](../../docs/en/anti-detect-ci-small.md) /
[中文预注册与运行手册](../../docs/zh-CN/anti-detect-ci-small.md) lists the required manual lead approval,
custodian, R1/R2 inputs, freeze order, projected 10.125 h pure capture at 8 slots (11-14 h
reserved) and budget planning.

    # Offline planning (no approval file is ever written by this code)
    python -m c1.gate validate --manifest <gate-manifest.json>
    python -m c1.gate plan --manifest <gate-manifest.json> --out <new-plan-dir>
    # Linux routed host, pre-freeze measurement only; never writes a manifest or approval
    python -m c1.gate smoke --manifest-draft <draft.json> --out <new-smoke-dir> --deploy-root <host-deploy-root> --code-root <eng/anti-detect-c1> --sessions-per-profile 3
    python -m c1.gate preflight --manifest <manifest> --approval <lead-approval.json> --code-root <eng/anti-detect-c1> --deploy-root <host-deploy-root> --offline-only
    # Linux routed capture host only, after separate exact-hash lead GO; the gate runtime starts
    # and cleans up the peer target plus S2/U2 servers itself (fresh generated paths required)
    python -m c1.gate run --manifest <manifest> --approval <lead-approval.json> --plan-dir <plan> --code-root <eng/anti-detect-c1> --deploy-root <host-deploy-root>
    # Package (Fernet key env only, never in files/logs)
    C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.package build --manifest <manifest> --approval <approval> --capture-dir <capture> --out <new-package-dir> --code-root <eng/anti-detect-c1> --deploy-root <host-deploy-root>
    python -m c1.package verify --package-dir <package-dir> --manifest <manifest> --approval <approval> --code-root <eng/anti-detect-c1> --capture-dir <capture> [--deploy-root <host-deploy-root>]
    python -m c1.package handoff --package-dir <package-dir> --out <handoff-dir> --model-dir <model> --evaluator-outputs-dir <eval-dir>

Gate capture uses one ephemeral `macvlan` client namespace per session on the routed uplink,
client-edge tcpdump (snaplen 96, orig_len preserved, pcap deleted after shape extraction), one
anonymous CSPRNG session ID per row, and a fresh tunnel candidate process inside each namespace.
Normal rounds run `normal.slots` sessions concurrently (round barrier, then next round), with an
IP queue preventing concurrent IP reuse; tunnel rounds run serially. Infrastructure failures
retry the whole round block up to `capture.max_block_attempts`; workload-integrity failures are
never retried and invalidate the candidate corpus. A global host-load monitor fails the entire
capture closed on any anomaly. Tail-gap (`captured != received - dropped`) is recorded as a
descriptive diagnostic with zero kernel drops required, consistent with attempt3.

Gate peer orchestration: `c1.gate` generates ephemeral PKI/configs into fresh paths under
`deploy_root`, refuses reuse, issues the S2 token with Lingran `ServerHost token issue`, generates a
random U2 password, and starts the routed peer's TCP/UDP target, Lingran S2 ServerHost and upstream
`tsubasa-tun` server (optionally inside `peer.namespace`). The generated S2 server/client configs use
the converged default `quicStream.profile: streamCoreV1` with `tcpFallback: true`: one shared UDP
listener plus T1/TLS-TCP fallback on the same peer port, and a top-level cover listener on a
distinct automatically selected TCP port (`_s2_cover_listener_port` skips target, peer, U2 and proxy
ports). S2 readiness requires the live logs `serve: listening`, `profile: streamCoreV1`,
`streamcore: ... alpn=ts1-streamcore/1`, `tcp-fallback: carrier=T1/TLS-TCP`, plus BOTH the UDP bind
and the TCP fallback bind in the peer namespace (`/proc/net/tcp{,6}` state 0A via
`_peer_tcp_port_bound` / `_wait_peer_tcp_bound`); a missing fallback log or TCP/UDP bind fails closed.
U2 remains the official upstream comparator with generated yamabiko config. When `peer.namespace` is set, target
TCP/UDP readiness probes run inside that namespace via `ip netns exec <ns>` (not on the host);
preflight requires the namespace to exist, while the no-namespace mode requires `peer_host` to be
a host-local IPv4 address. Harness-generated secret environment
names are `LINGRAN_C1_TOKEN` (S2 gate) and `LINGRAN_PILOT_TOKEN` (pilot); the retained
`TSUBASA_PASSWORD` env name exists only because the official upstream U2 binaries read it. Secrets are injected only into fresh
candidate launch environments (`ENV:` references are satisfied by these runtime overrides, never
written to configs), peer logs are redacted, and generated files/processes are cleaned up on
failure.

Capture saves live peer readiness before stopping the peer; stopped status (`ready=false`) is never
treated as readiness. Cleanup requires all peer processes stopped and all generated paths removed
with no errors or residual paths; cleanup/stop failures, host-load anomalies, window overruns and
session failures write a `capture-summary.json` with `final=false` (fail-closed) before raising.
`platform.hostname` must be a concrete RFC-1123 hostname; null/placeholders are rejected
with an explicit error. `peer` config paths are fresh relative paths under `deploy_root`; S2/U2
listener ports must differ from target ports and generated paths must not shadow frozen binaries.

Pre-freeze Linux smoke measurement (NOT_A_GATE; never writes a manifest or approval):

    python -m c1.gate smoke --manifest-draft <draft.json> --out <new-smoke-dir> --deploy-root <host-deploy-root> --code-root <eng/anti-detect-c1>

The draft validator intentionally skips budget/roles/window fields so an unmeasured draft can be
used, but still validates operational platform/path/candidates/capture/schedules/artifacts/peer/
evaluator fields; operational platform/hostname/path/peer must therefore be concrete before smoke,
and the incomplete prep drafts (null host/path) still fail validation until a human fills them.
Smoke runs real routed sessions through the same per-session macvlan/tcpdump/
candidate path: at least 3 sessions per normal profile and 1 per candidate/workload cell; writes
`gate-smoke-measurements.json` with recommended measured byte fields only after all sessions
succeed, live peer readiness was true, peer cleanup reports zero errors/residual paths and
host-load stays clean. Peer stop/cleanup failures fail closed: `gate-smoke-error.json` is written
with `final=false`, and no success measurement file is emitted. A human must populate a fresh
full manifest and re-freeze; the full gate manifest validator still rejects missing/null budget,
roles, window or hostname fields. On a `low-spec` manifest the success status is
`C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` with `evaluation_profile: low-spec` and
`profile_notice`; recommended fields include the low-spec policy. The real R4 smoke completed
15 normal sessions (5 profiles x 3) and 12 tunnel sessions (S2/U2 x W1..W6 x 1) with both peers
live-ready, session integrity OK and zero cleanup residue. Before R4 passed, real attempts exposed
and fixed two harness defects: the S2 top-level cover listener collided with the T1 fallback TCP
port, and the macvlan session tag derived from the attempt tag contained invalid characters/length;
both now have regressions. Smoke output on the low-spec host was ~22.6 MB total (raw-shape ~22.1 MB,
features ~89 KB). Measured bytes and load values are recorded in the runbook; raw evidence stays
outside tracked files (no host addresses or captures are committed).

`c1.package build` validates every scheduled session, ledger/session/feature file hash, BPF
attribution, zero kernel drops, host-load cleanliness, split/count structure, and frozen minima
before calling the encrypted custody builder. It writes a separate `GATE-PACKAGE-MANIFEST.json`
and attestation; outputs are labeled `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`, never a C1 verdict.
`verify` rechecks file hashes, D/B privacy, encrypted custodian bundle and (with capture dir)
label/candidate binding. `evaluate` now also writes `calibration-scores.jsonl` for every D
calibration session so the evaluator source is complete for adjudication and R1 reproduction.

**Honest limits:** offline tests cover manifest/approval negativity, budget math, schedule
integrity, freeze/artifact checks, retry semantics, synthetic ledger validation and small
package/custody round-trips with an injected Fernet test double, plus mocked `run_gate_capture`
peer-lifecycle/fail-closed tests, namespace probe command tests and `run_gate_smoke` cleanup
gating tests. The R4 Windows Python suite ran **92 tests in 131.494 s, OK (skipped=3)**. The
ci-small branch adds offline tests for profile constants/status labels, exact minima and
fail-closed validation, model alpha-grid/profile binding, ci-small adjudication on 0.050/0.100,
manifest/plan/smoke/capture/package/handoff labels and legacy standard/low-spec compatibility;
on Windows the final ci-small branch suite ran **101 tests in 134.597 s, OK (skipped=3)** (two
`C1_SLOW_TESTS`-gated and one POSIX exec-bit test). No ci-small smoke, capture, LightGBM
training, package, custodian or R1/R2 run exists.
The real Linux smoke exercised peer PKI/token/config generation, StreamCoreV1/T1 and U2 startup,
live readiness, per-session macvlan namespaces, tcpdump capture, worker integrity, cleanup, and
low-spec host-load checks for 27 sessions only. It did NOT run a full 30k/50k corpus, LightGBM
training, package build or R1/R2; no approval, custodian, independent red-team identity, frozen
governing preregistration document or complete gate manifest was supplied, and no A1 contact has
occurred. A smoke measurement is not a gate verdict or original C1 evidence. Resource/time
projections, unresolved blockers and the full freeze procedure are in the
[English runbook](HOST-RUNBOOK-LINUX-X64.md) and [Chinese runbook](HOST-RUNBOOK-LINUX-X64.zh-CN.md).

## Generator v2 (PROPOSED for review; no gate claim)

Generator v2 changes only normal-background pacing to fit the capture disk/transfer budget without changing gates, thresholds, sample counts, comparators, or verdict rules:

- One `SessionTokenBucket` per normal session, shared by all concurrent flows **and both directions**. Frozen decimal-Mbit/s caps: web 0.35, streaming 0.45, bulk 0.40, conferencing 0.25, api 0.40 (mean 0.37 Mbit/s = 46,250 bytes/s across five profiles); initial burst capacity 8,192 bytes (`NORMAL_RATE_BURST_BYTES`). A `deadline` denial consumes no token and ends the flow/window cleanly. Bytes are charged tx/rx separately and audited in `rate_limit`.
- Normal result fields: `rate_cap_version="normal-shared-bucket-v2"`, `rate_cap_mbps`, `bytes_received`, and `rate_limit` snapshot (`rate_bytes_per_s`, `capacity_bytes`, `bytes_tx`, `bytes_rx`, `total_consumed`, `average_bytes_per_s`, `elapsed_s`, `deadline_denied`, etc.). Tunnel workloads W1–W6 keep their frozen RateLimiter and behavior; only `_consume` dispatch is shared.
- Bulk profile sizes L so upload + echo on the shared bucket fit inside 90% of `(duration_s-0.5)` budget with both directions charged; `bytes_total=L+echo`; for download profiles `bytes_total` counts completed downloads while partial deadline-denied downloads still consume rx tokens (visible in `bytes_rx >= bytes_total`).
- `c1.campaign plan` accepts `normal.rate_caps_mbps` absent or exactly equal to the frozen five-profile table; any mismatch/partial map raises `C1Error` before writing a plan. PLAN records `normal_rate_cap_version` and `normal_rate_caps_mbps`. `run_normal_campaign` validates the same caps before capture (still NON-GATE fail-closed).
- Local non-gate evidence: full suite with `C1_SLOW_TESTS=1` and 30 s × five-profile loopback smoke (`python -m c1.smoke --workloads '' --normal-duration-s 30`). Smoke realized bytes per 30 s session (generator tx+rx counters on loopback): web 1,188,214; streaming 1,294,421; bulk 1,327,491; conferencing 944,680; api 1,506,671 bytes; sum across 10,000 sessions of each profile = 62.615 GB decimal for the 50,000-session normal target; all five `completed=true`, `integrity_ok=true`, `errors=[]`, status `NOT_A_GATE`. This is loopback direct-target pacing mechanics only, not a routed tunnel capture and not C1 evidence. Realized full-C1 transfer also includes tunnel workloads (W4 ~15 MB/session cap, others smaller), so the exact total is a preflight projection and must be checked on the approved host before gate capture. The 74.7 GB free A1 disk still requires an explicit byte-cost/safety-margin amendment before any gate run; no gate execution is authorized here.
- Honest limits at the time of that generator-v2 comparison: no real S2/U2 captures with generator v2, no LightGBM, no R1/R2, and only the sequential normal comparison runner. R4 now has a real low-spec routed smoke (27 sessions, see R3/R4 note and runbook) but still no full gate capture, LightGBM training or R1/R2. A1 H5 ARM64 evidence is separate non-gate loopback parity work under lead m02620.

Feature rows now stream once through `JsonlStreamWriter` into `features/all.jsonl`; each row is
written once and cumulative bytes equal the final file size (~102 MB for 50,000 feature rows at
~2 KB/session), eliminating the previous O(N^2) rewrite (~2.55 TB cumulative at target).

### Earlier sequential-runner resource/time analysis (historical; superseded by the current gate orchestrator projections in the runbook)

- Sequential 50,000 normal sessions x 30 s observation = 1,500,000 s = **17.36 days** of
  observation alone, plus tunnel sessions; the delivered sequential normal runner cannot meet a
  1–2 day capture budget. The earlier "~5–7 working days total with 1–2 day capture" claim is not
  supported by the delivered sequential code and is withdrawn until the gate orchestrator exists
  and is benchmarked.
- Gate design requires per-session isolated normal namespaces with background load. To fit 24 h
  of pure observation requires at least ceil(50,000*30 / 86,400) = **18 concurrent normal
  slots**; a practical design target is **32 concurrent isolated slots** = 46,875 s = **13.02 h**
  pure observation (plus setup/rotation/overhead; 16 slots = 26.04 h). The R4 gate orchestrator
  now implements per-session macvlan namespaces and concurrent normal slots, and real low-spec
  smoke validated its mechanics for 27 sessions. `_validate_budget` projections at the frozen
  durations are **21.875 h minimum / 41.125 h target** pure observation at 32 slots (or 18 h /
  34.625 h at 64 slots), plus setup, retries and analysis; however no full-corpus gate capture has
  been approved or run, and the smoke-derived raw-only byte extrapolation (~80.7 GiB at target)
  already exceeds the 58 GiB free root of the smoke host before wire overhead/headroom.
- Storage/transfer estimates otherwise unchanged: ~100 GB disk + ~100 GB transfer budget; target
  1,440 tunnel sessions and 50,000 normal sessions; dedicated Linux x64 routed testbed VMs with
  4–8 vCPU/16–32 GB RAM capture host and 8–16 vCPU/32 GB training host, isolated red-team VM.
  A1 has not been contacted and requires separate lead authorization plus capability/non-interference
  confirmation. GitHub Actions is unsuitable for gate capture (design §10).

## Honest status

- Ran on R4 (local Windows 10 offline suite; real Linux x86_64 low-spec routed smoke):
  `python -m unittest discover -s tests` ran **92 tests in 131.494 s, OK (skipped=3)** at final
  state (2 slow tests gated by `C1_SLOW_TESTS=1`, 1 POSIX-only test skipped on Windows), including
  the peer-asset/readiness/retry regressions. Unit
  tests cover low-spec thresholds/fail-closed behavior, plan/smoke/capture/package profile labels,
  StreamCoreV1/T1 config and readiness, round-2 custody/adjudication regressions, and synthetic
  mechanics. The Linux low-spec smoke produced `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`
  with 27/27 sessions, 70 clean load samples, code freeze OK (17 files, tree SHA-256
  `409dcf1a1915a88cba4d2b497890bbcb0f8cb67e4f4922dd7fe5e80e2ef8864a`), artifact hashes OK and
  peer cleanup OK. Raw evidence is archived outside tracked files; all artifacts are NON-GATE
  measurement / low-spec-labeled, never original C1.
- NOT run anywhere: a ci-small smoke or capture, a full 30k/50k-session gate capture (only the
  27-session low-spec smoke ran),
  LightGBM training (not installed on the smoke host), independent R1/R2, custodian operation,
  full gate packaging or evaluation. The 10,000-replicate full-minima fixture is synthetic-score
  mechanics only, not a real C1 corpus. C1 remains NOT RUN/BLOCKED; overall anti-detect remains
  SUPERIOR-ELIGIBLE/NOT PROVEN.
- Open pre-gate interpretation points for lead/reviewer decision (no gate threshold changes):
  none. Lead froze (1) full declared observation durations per workload (W1 30/W2 120/W3 90/W4 30/
  W5 60/W6 90 s; W6 includes idle and resume) and (2) the mixed offered-rate caps above on
  2026-12-30. These clarifications do not change gates or thresholds and were implemented in the
  round-2 review-fix commit; independent re-review is still required before any C1 execution.

## R2 section 2.4 routed ARM64 resource-only pilot (historical pre-rename pilot contract; NOT RUN on Lingran)

Branch `v1/eval/anti-detect-c1-pilot` (base `13d70e23`, genv2 tree). `c1/pilot.py` implements ONLY the preregistered non-gate resource pilot requested by lead after R2 review; it does not implement or authorize full C1 gate execution.

- **Counts**: 150 normal sessions (30 each web/streaming/bulk/conferencing/api, 30 s) + 60 tunnel sessions (S2 and U2 x W1..W6 x 5) = 210; U1 disabled; no holdout/splits; every session ledger row and output carries `gate_status=NOT_A_GATE`. Pilot data never enter train/calibration/holdout/model/red-team.
- **Fail-closed approval**: `python -m c1.pilot run` requires a separate `c1-routed-arm64-resource-pilot-approval-v1` JSON whose `approved_manifest_sha256` equals the frozen manifest's SHA-256, whose `decision` is `APPROVED_RESOURCE_PILOT_ONLY`, whose `granted_at_utc` parses as a UTC timestamp not in the future, whose `scope` equals `manifest.approval_request.scope` exactly, and whose lead-granted UTC window contains the current time and lies inside the manifest's `window_request` bounds; `bench_lab_idle_confirmed`, `no_gate_claim_acknowledged`, and `cross_published_s2_provenance_accepted` must all be true. The last flag records explicit root/lead acceptance of the frozen cross-published S2 ARM64 binaries (or else root must demand an A1-native rebuild/new manifest). `runtime.host_load_policy` is frozen in the manifest and must equal `host_load_limits(platform.cpu_count)`. The window is checked at preflight, before every session, immediately after every session, and again before final acceptance/projection, so the last session cannot overrun the window and still PASS. Plan/local tests require no approval and perform no capture.
- **Default-now approval regression**: `validate_approval` initializes `now = now or _now_dt()` before comparing `granted_at_utc`, so the production `run_pilot` call (which omits `now`) reaches the approval check instead of raising `TypeError`; tests cover both direct no-`now` validation and the real `run_pilot` entry path before output creation.
- **Routed path**: Linux arm64 root-only; ephemeral client/server network namespaces joined by a veth pair, IPv4 only, IPv6 disabled inside those netnamespaces only, no host /etc/hosts or sysctl or bench-lab edits. Normal sessions use DirectTcpAdapter from inside client ns to target server_ip:19001 (TCP + UDP echo). Tunnel sessions: S2 (server+CLI built from clean 650bcc98 linux-arm64, pinned libmsquic 2.6.5) on port 24443 with local SOCKS proxy 127.0.0.1:21080 and target server_ip:19001; U2 official v313.43 tsubasa-tun + yamabiko with `look = "quic"`, `look-name = "a.site.example"`, FEC + streams TCP, local SOCKS 127.0.0.1:21080, inner target 10.252.0.1:19001. Target is the frozen c1 synthetic TargetServer + UdpEchoServer. No tc/netem shaping; generator v2 app-level shared token bucket supplies normal pacing.
- **Capture**: separate tcpdump per session inside server namespace on server veth `c1ps`, `-i c1ps -s 96 -U -B 4096 -w <pcap> "host <client_ip> and host <server_ip>"`, orig_len preserved, pcap unlinked after hash/extraction. Raw shape uses `shape_records_from_pcap_file`; features use frozen `extract_raw_file` with declared workload windows (30/120/90/30/60/90 s; normal 30 s).
- **Per-session evidence**: pcap SHA-256/bytes, tcpdump captured/received/dropped counts + stderr hash, shape stats, outer wire bytes/packets by direction, BPF attribution (matched/skipped), exact raw-shape JSONL bytes/SHA, exact feature row bytes/SHA, flow count, integrity result/digests, duration, and observable TCP handshake/ACK/FIN/RST/retransmission counts plus UDP/QUIC long-header counts. QUIC ACK/CONNECTION_CLOSE/stream retransmissions are encrypted and not observable at snaplen 96; this limitation is recorded per session rather than reporting fake outer counters.
- **Host load (fail-closed)**: before/during/after each phase snapshots (UTC, loadavg, whole-host CPU counters, Linux PSI `/proc/pressure/{cpu,io,memory}` some avg10, MemAvailable, swap free/total, root disk, /proc/diskstats, host /proc/net/dev, process pid/comm/exe basename only — no cmdline/environ/secrets). Baseline before each phase must be clean: `loadavg1 <= max(1.5, 0.5*ncpu)` (<=2.0 on A1 4 vCPU) and PSI some avg10 <= cpu 5 / io 10 / memory 5; `/proc/pressure` must be readable and well-formed or preflight/phase fails. During/after: abort on PSI some avg10 > cpu 10 / io 20 / memory 10, host CPU busy >= 85% over any sampled interval or the full before→after interval, `loadavg1 > max(2.0, 0.75*ncpu)` (<=3.0 on A1), swap free decreasing, bench-lab process name detection, MemAvailable < 4 GiB, or root free < 25 GB; every after snapshot is evaluated and anomalies are recomputed at phase finish (`_finish_load`), not only during sampling. CPU counters must advance across samples and across before→after (stalled/missing counters fail closed). These thresholds target material co-tenant interference; sub-threshold noise remains possible and is disclosed as a limitation. Pilot checkpoints abort if root free < 30 GB. No secrets in argv/config: S2 token via environment credential only (redacted from logs if leaked), U2 TSUBASA_PASSWORD via child env only; ephemeral PKI and token store removed after each phase.
- **Binary modes**: the payload tar is repacked deterministically with owner-only-writable modes: every regular ELF file 0755, every non-ELF regular file 0644, every directory 0755 (no group/other write, no links). `verify_binary_entries` requires owner execute only for the four genuine entrypoints (`candidate.server_host`, `candidate.cli`, `upstream.binaries.tsubasa_tun`, `upstream.binaries.yamabiko`), accepts managed DLLs and shared libraries as non-executable 0644, and rejects group/world-writable listed binaries on POSIX; archive/tar modes are independently checked by prep verification.
- **Runtime dependency (numpy)**: `c1.features` (imported by `pilot.py`) imports numpy, while A1's `/usr/bin/python3` 3.14.4 has neither numpy nor pip. The upload-ready payload therefore includes the official PyPI numpy 2.6.0 cp314 manylinux aarch64 wheel at `deps/numpy-2.6.0-cp314-cp314-manylinux_2_27_aarch64.manylinux_2_28_aarch64.whl` (15,948,916 bytes, SHA-256 `06173679c7845830b4839f495f556175244b839af30ef1d73b7adce69b48fb0c`, mode 0644, license metadata supplied by wheel). Deployment extracts it offline with stdlib `python3 -m zipfile -e <deploy_root>/deps/<wheel> <deploy_root>/python`; `pilot.py` prepends `<deploy_root>/python` to `sys.path` before importing features and adds it to `PYTHONPATH` for its target/worker Python children. No pip/network is needed on A1. This dependency is not used to justify or alter any C1 gate threshold; full C1 training/statistics still need its own documented requirements.
- **Projection**: `compute_projection` implements R2 §2.4 verbatim: per-stratum U = 2.0 * max(observed max, mean + 3*sample stdev), or 2.0 * observed max if stdev zero/undefined; stored = target (10,000/profile normal; 120/cell tunnel) raw + feature global envelope × 51,440 sessions + 0.5 GB + 3 GB; transfer = target envelope wire sums; decimal GB; requires start free >= 60 GB (min of before/after), projected stored <= 30 GB, projected free after >= 25 GB, transfer <= 100 GB, zero drops, valid attribution, clean host load. PASS is resource evidence only, never a gate or anti-detect claim.

Commands (from `eng/anti-detect-c1`):

    python -m unittest tests.test_pilot -v
    python -m c1.pilot plan --manifest <frozen-manifest.json> --out <plan-dir>
    sudo -n /usr/bin/python3 -m c1.pilot run --manifest <deploy-root>/pilot-manifest.json --approval <deploy-root>/pilot-approval.json

No capture has been run by this branch; event/plan/approval/freeze material is in `tmp/v1.0.0-run/runs/c1-pilot-routed-arm64-prep-20261231/`.

### Target manifest contract fix (attempt 1 pre-capture failure)

Attempt 1 (`56d53953…`, commit `cd5e646a…`) stopped at 0/210 sessions with `phase normal: KeyError: 'port'`. The approved manifest uses the real topology shape `target: {bind, tcp_port, udp_port, implementation}`; the unit fixture had `{port, udp_port}`. `pilot.py` now validates integer `tcp_port`/`udp_port`, exposes `target_tcp_port(man)`, uses it for S2 config and every namespace target start/check, and the fixture uses `tcp_port`. Regression tests reject a manifest with only legacy `port` and assert generated S2 server/client configs reference 19001. Attempt 2 uses fresh deploy root `/home/ubuntu/c1-pilot-arm64-20261231-02` / out_dir `.../results`; no gate/capture change.

### Amendment 04: IPv4-only BPF and post-worker capture drain (attempt 3 prep)

Attempt 2 stopped at 91/210 because the frozen Ethernet BPF `host A and host B` also matched two ARP frames; the analyzer failed closed on `packets_skipped=2` even though worker integrity was clean. The frozen filter is now `ip and host <client_ip> and host <server_ip>` (enforced by `validate_manifest`), shape/analysis records split skipped packets into `non_ip_packets` and `ip_mismatched_packets`, and `pcap_attribution_ok` requires both zero plus `packets_skipped=0` and `packets_matched>0`. After a clean worker exit the runner sleeps frozen `post_worker_drain_s=0.5` before stopping tcpdump, recording `capture_drain_applied_s`, to flush received-by-filter tail packets. ARP regression uses a real-shaped pcap with Ethernet/IPv4/UDP frames plus ARP request/reply and a mismatched IPv4 frame at snaplen 96. Attempt 3 uses fresh deploy root /home/ubuntu/c1-pilot-arm64-20261231-03, fresh results path, same 210 sessions/seeds/caps and a new window/approval; attempt 2 evidence remains immutable NOT_A_GATE.
