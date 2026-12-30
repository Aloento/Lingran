# C1 anti-detect evaluation harness (implementation preparation only)

**Status: C1 IMPLEMENTATION PREPARATION — NOT A GATE CLAIM.**
Branch: `v1/eval/anti-detect-c1` (worktree `C:/Codes/Tsubasa-Sharp-wt/anti-detect-c1-eval`).
Controlling design: `tmp/v1.0.0-run/reports/anti-detect-eval-c1-design.md` SHA-256
`38388c0be0ba00210233297a4c73012f3d6d72f02164156c7d0cfaa93fc3933a`; plan v1.2
`fcdc8031dd613ffbcc766dfc81700fd4b6c2150d6ea0dd60ca03892d675f7344`.
Gate text, thresholds (0.1% and 1% FPR, one-sided 95% bootstrap lower bound > 0 at both,
independent R1/R2 blind red team), workloads, sample minima and verdict rule are unchanged.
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
| `c1/normal.py` | Five synthetic normal profiles (web, streaming, bulk, conferencing, api) |
| `c1/capture.py` | tcpdump snaplen-96 wrapper and pure-Python classic-PCAP shape extractor |
| `c1/schedule.py` | Seeded block schedules, CSPRNG session/group IDs, split assignment, minima check |
| `c1/custody.py` | Development D / blind B packages, label-strip check, Fernet custodian-only labels bundle + decryption |
| `c1/model.py` | Primary LightGBM trainer, grouped CV, calibration, sealed scoring, cluster bootstrap, fail-closed R1/R2 adjudication |
| `c1/campaign.py` | Campaign manifest planning; NON-GATE-only Linux tcpdump tunnel/normal mechanics with streaming feature output |
| `c1/mechanics.py` | NON-GATE synthetic mechanics dry-run + synthetic resource extrapolation |
| `c1/smoke.py` | NON-GATE loopback direct-target smoke for all workloads and normal profiles |
| `c1/cli.py` | train / evaluate / adjudicate command wrappers (custodian key via env) |
| `tests/test_c1.py` | Unit/regression tests; slow local workload/mechanics tests gated by `C1_SLOW_TESTS=1` |
| `requirements.txt` | Python dependencies (LightGBM + cryptography are required for gate mode) |
| `campaign-manifest.example.json` | Non-secret non-gate manifest template |
| `HANDOFF-REDTEAM.md` | Custody chain, R1/R2 procedure, denominators/adjudication, attestation checklist |
| `NOTES.md` | Round-2 review fixes, lead-frozen interpretation, scope/limits of minima attestation |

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
gate orchestration is implemented and validated on the Linux testbed.

Feature rows now stream once through `JsonlStreamWriter` into `features/all.jsonl`; each row is
written once and cumulative bytes equal the final file size (~102 MB for 50,000 feature rows at
~2 KB/session), eliminating the previous O(N^2) rewrite (~2.55 TB cumulative at target).

### Corrected resource/time plan (honest)

- Sequential 50,000 normal sessions x 30 s observation = 1,500,000 s = **17.36 days** of
  observation alone, plus tunnel sessions; the delivered sequential normal runner cannot meet a
  1–2 day capture budget. The earlier "~5–7 working days total with 1–2 day capture" claim is not
  supported by the delivered sequential code and is withdrawn until the gate orchestrator exists
  and is benchmarked.
- Gate design requires per-session isolated normal namespaces with background load. To fit 24 h
  of pure observation requires at least ceil(50,000*30 / 86,400) = **18 concurrent normal
  slots**; a practical design target is **32 concurrent isolated slots** = 46,875 s = **13.02 h**
  pure observation (plus setup/rotation/overhead; 16 slots = 26.04 h). Tunnel sessions with
  serialized randomized blocks add roughly ~7 h at local loopback speeds (routed-path timeouts
  may add more), so overall wall time depends on the concurrent namespace/background orchestrator,
  which is NOT implemented or validated here.
- Storage/transfer estimates otherwise unchanged: ~100 GB disk + ~100 GB transfer budget; target
  1,440 tunnel sessions and 50,000 normal sessions; dedicated Linux x64 routed testbed VMs with
  4–8 vCPU/16–32 GB RAM capture host and 8–16 vCPU/32 GB training host, isolated red-team VM.
  A1 has not been contacted and requires separate lead authorization plus capability/non-interference
  confirmation. GitHub Actions is unsuitable for gate capture (design §10).

## Honest status

- Ran locally (Windows 10, Python 3.14.7, direct loopback target; NO real tunnel candidate):
  unit/regression tests (32 tests; fast suite 30 pass + 2 skipped slow in ~93 s including the
  10,000-replicate full-minima synthetic adjudication fixture, slow suite 2 pass with
  `C1_SLOW_TESTS=1`), round-2 regressions (round-contiguous normal execution with exactly two
  split transitions; shared `execution_order` helper; 12 anonymous train groups with custodian
  `train_group_map`; unbalanced/missing map rejection; sub-10k replicate guard and non-gate path;
  declared feature windows), W3 exact byte counts with sink target, synthetic positive/null
  mechanics, real Fernet encrypted custody and CLI loader/evaluate with a temporary cryptography
  install, gate-like manifest refusal tests, pcap parser fixture. All artifacts are NON-GATE.
- NOT run locally or anywhere: real S2/U2/U1 tunnel captures, tcpdump gateway capture, LightGBM
  training (not installed), independent R1/R2, or the concurrent isolated normal/background gate
  orchestrator. The 10,000-replicate full-minima fixture is synthetic-score mechanics only, not
  a real C1 corpus. C1 remains NOT RUN/BLOCKED; overall anti-detect remains
  SUPERIOR-ELIGIBLE/NOT PROVEN.
- Open pre-gate interpretation points for lead/reviewer decision (no gate threshold changes):
  none. Lead froze (1) full declared observation durations per workload (W1 30/W2 120/W3 90/W4 30/
  W5 60/W6 90 s; W6 includes idle and resume) and (2) the mixed offered-rate caps above on
  2026-12-30. These clarifications do not change gates or thresholds and were implemented in the
  round-2 review-fix commit; independent re-review is still required before any C1 execution.
