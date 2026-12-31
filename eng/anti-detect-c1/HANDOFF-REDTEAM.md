# C1 independent red-team and custody handoff plan (PREPARATION)

Status: implementation preparation; release-grade offline gate/package/red-team handoff code is
in branch `v1/agent/anti-detect-c1-release` (see `RELEASE-GATE-PREREGISTRATION.md`); **C1 execution is not authorized**, no real corpus exists,
no custodian or red-team member has been named, and **A1 has not been contacted**. This document
operationalises design sections 7–8 without changing gates or thresholds.

## 1. Roles and independence (lead-named before capture)

| Role | Holder | Key duties |
| --- | --- | --- |
| Lead / independent reviewer | REPLACE | Approves frozen design/manifest/platform/path/artifacts/budget, audits labels and thresholds, signs verdict |
| Evaluation owner | anti-detect-eval (or lead designee) | Owns capture/feature/training/calibration/scoring code; never tunes on holdout; no product S2 authorship |
| Candidate owner | S2 owner / upstream provenance verifier | Supplies immutable approved S2 clean archive and verified official upstream Linux assets; no holdout access |
| Data custodian | REPLACE — independent of red team and S2 implementation | Holds custodian-only holdout labels + candidate map + encryption key; verifies blinding; receives submissions; unseals only after evaluator and red-team submissions are locked |
| Independent red-team lead/analysts | REPLACE — not S2/cover authors, not primary evaluator | R1 executes frozen pipeline; R2 builds and freezes own detector using D only; signs scores/method/attestation before unblinding |

All roles sign an independence attestation before receiving data: relationship to S2, no prior
access to holdout contents/labels/candidate mapping, tooling/data provenance. Any breach voids
the run and needs a new holdout.

## 2. Packages produced by `c1.custody.build_packages`

- **D — development package** (`development-D/features.jsonl`): normal train + normal calibration +
  tunnel train-half; has binary `label`, `split`, anonymized CSPRNG `group_id`, `round` (for
  grouped CV only), extractor metadata and 281 numeric features. No candidate/workload/profile
  identity, no holdout. Optional `raw-shape/` files use only the six allowlisted shape keys.
- **B — blind holdout package** (`blind-B/features.jsonl`): rows contain exactly
  `session_id`, `extractor_version`, `feature_names_sha256`, `features`; opaque session IDs are
  CSPRNG tokens not derivable from run_id/candidate/workload/round/slot. No label, candidate,
  workload, profile, round, block or split keys. Optional raw-shape rows likewise carry no
  payload/addresses. `c1.custody.blind_check` fails the build on any violation.
- **Custodian-only bundle** (`custodian-only/holdout-labels.sealed.json`): full mapping of opaque
  session_id to kind/candidate/workload/profile/label/round/block/split/dev_group, plus
  `train_group_map`: anonymous train `dev_group` -> {candidate, workload} for the 12 tunnel train
  cells. D exposes only the opaque group_id, so train minima are checked custodian-side via this
  map (one group per cell, >=30 per cell, balanced) without leaking candidate/workload into D.
  In gate mode the bundle
  must be encrypted (Fernet with a 32-byte key held by the custodian; key never in packages or
  repo). Sealed files contain only scheme/token/count metadata, no plaintext `data`. The CLI
  decrypts in memory when `C1_CUSTODIAN_KEY_HEX` is set for `evaluate`/`adjudicate`; wrong or
  missing key fails closed. Local prep host verification used a temporary `cryptography` install
  and unit-test Fernet double.

Handoff includes SHA-256 of every file (`PACKAGE-MANIFEST.json`), row counts, blind label-strip
check, and a signed receipt. Raw PCAPs are deleted after shape extraction unless a limited audit
sample is retained under custodian control.

Release-grade packaging is performed only through `c1.package` after an exact-hash approved
capture (`C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT`) passes ledger/feature/capture attribution,
schedule, host-load and minima validation. `c1.package build` always encrypts the custodian
bundle (Fernet key via `C1_CUSTODIAN_KEY_HEX`, never written) and writes
`GATE-PACKAGE-ATTESTATION.json` plus `GATE-PACKAGE-MANIFEST.json` binding manifest/approval SHA,
capture summary/ledger/features/schedules, code-freeze and artifact hashes. Status is strictly
`C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`, never a verdict. `c1.package verify` rechecks file
hashes, D/B privacy, sealed bundle, and with `--capture-dir` revalidates capture and label/candidate
binding. `c1.package handoff` copies role-separated R1/R2 inputs and deliberately excludes
`custodian-only/` and all keys.

## 3. R1 — frozen-pipeline reproduction

1. Evaluator freezes trained primary LightGBM model, hyperparameters, seeds, feature extractor
   hash, thresholds and scoring code before any holdout score is computed; sends red team the
   sealed pipeline and B features (no labels/map).
2. Red team runs the frozen pipeline in its own isolated environment on B, producing per-session
   holdout scores JSONL (`session_id`, `score` only) **and calibration scores for every D
   calibration session_id** (`session_id`, `score` only). It submits the scores + calibrations +
   report + SHA-256 commitment before unblinding. The evaluator likewise stores its holdout scores
   and calibration scores for adjudication.
   `c1.cli evaluate` now writes both `holdout-scores.jsonl` and `calibration-scores.jsonl`
   (`session_id`,`score` only) so the evaluator source is complete without recomputation.
3. Evaluator/custodian checks R1 reproduction of: holdout scores (max abs diff within stated
   tolerance, default 1e-9), thresholds recomputed from calibration scores, calibration scores
   themselves, pooled and per-workload TPR, per-workload TPR Clopper-Pearson 95% CIs, realized
   normal-holdout FPR and CP 95% CIs, and Delta point/one-sided 95% lower/upper bounds. Any
   mismatch is a procedural blocker, not a pass. Fixed-threshold-only bootstrap intervals are
   refused; calibration scores are mandatory for the gate CI.

## 4. R2 — independent blind detector

1. Red team receives only D plus B feature/raw-shape rows and documentation. It may engineer its
   own features/classifier and calibrate on D (binary labels only). It must freeze model,
   thresholds, code and report hash before scoring B.
2. It returns B per-session scores, its own calibration scores for D calibration session IDs
   `(session_id, score)`, method/report and signed attestation. No candidate identity is available.
3. After both evaluator and red-team submissions are locked, custodian unseals labels + candidate
   map. No second attempt on the same holdout; any new holdout requires a new predeclared run.

## 5. Adjudication command and criteria

Prepare `sources.json` (paths relative to working dir are allowed; every source requires
`calibration_scores`; optional `thresholds` are cross-checks and must match recomputation):

    {
      "evaluator": {"scores": "evaluator-holdout-scores.jsonl", "calibration_scores": "evaluator-calibration-scores.jsonl"},
      "r1": {"scores": "r1-holdout-scores.jsonl", "calibration_scores": "r1-calibration-scores.jsonl"},
      "r2": {"scores": "r2-holdout-scores.jsonl", "calibration_scores": "r2-calibration-scores.jsonl"}
    }

Then (key supplied via environment only; never place it in files/commands/artifacts):

    C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli adjudicate --dev <D/features.jsonl> --custodian-labels <custodian-bundle> --sources-json sources.json --model-meta <model-dir/model-meta.json> --out adjudication.json --replicates 10000

The adjudicator recomputes thresholds and resampled-threshold bootstrap intervals from each
source's supplied calibration scores, computes pooled equal-workload TPR, per-workload TPR + CP
95% CIs, normal-holdout FPR with CP 95% CIs, and the one-sided 95% lower bound of Delta =
TPR_U2 - TPR_S2 at alpha 0.001 and 0.01. It fails closed unless all sources have calibration
scores, the primary model metadata proves frozen eligibility (`gate_eligible=true`,
LightGBM, 5 CV folds requested/effective, 24 search evals, feature digest, matching thresholds),
  full C1 sampling minima are met (including per-candidate/workload train counts from the
  custodian `train_group_map`), at least 10,000 cluster-bootstrap replicates are used, R1
  reproduces scores/thresholds/calibration/metrics, and all
three sources pass both alpha criteria. It reports explicit `gate_readiness_failures`,
`gate_minima_failures`, `primary_model_gate_check`, `r1_reproduction` and status
`C1_NOT_PROVEN_BLOCKED` vs `C1_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF`; lead/reviewer
  still sign the verdict. Sub-10,000 bootstrap replicates raise `C1Error`; the explicit
  `allow_small_nongate=True` Python-only engineering path forces a readiness failure and can never
  emit a supported/AWAIT gate status. The map check is an attestation over supplied custodian
  data, not independent verification of raw captures.

Gate effect unchanged: **C1 + red-team clause is satisfied only if primary C1 passes (lower bound
of Delta > 0 at both alpha targets on a valid holdout meeting sampling minima) AND R1 and R2 both
reproduce separation in the same direction at both targets with one-sided 95% CI excluding
equality.** If R2 shows S2 TPR >= U2 TPR, report falsification for the tested population. Missing
or invalid red-team results leave the gate NOT PROVEN/BLOCKED; never a pass.

## 6. Capture/resource preconditions (corrected, honest)

- Capture runners are NON-GATE-only and fail closed on gate_candidate mode, gate status or
  isolation metadata; the sequential normal runner is not gate-ready. Whole-round cluster splits
  prevent round leakage in normal train/calibration/holdout; whole-round counts are recorded in
  the schedule (`split_rounds`/`round_counts`).
- Sequential normal capture at target is 50,000 x 30 s = 17.36 days observation alone, so it
  cannot meet the capture budget. Gate requires concurrent isolated normal namespaces with
  background traffic: at least 18 concurrent slots to fit 24 h pure observation; 32 slots =
  ~13.02 h pure observation. That orchestrator, edge attribution, and overhead preflight are not
  implemented/validated and must be completed and benchmarked before any gate capture; the prior
  5–7 working-day total remains a target contingent on that work, not a claim from the delivered
  sequential code.
- Tunnel sessions 1,440 and normal 50,000 target/minima unchanged; storage/transfer budget ~100 GB
  disk + ~100 GB transfer unchanged. A1 not contacted; separate authorization required.

## 7. Pre-handoff checklist (all still open)

- [ ] Lead approves design/manifest/platform/path, S2 commit + clean archive hash, official
      upstream v313.43 Linux asset + yamabiko checksums, budget and host (not GitHub Actions for
      capture; A1 requires separate lead authorization and capability check).
- [x] Lead froze pre-gate interpretation points (2026-12-30, no gate threshold changes): feature
      window = each workload's declared full observation duration (W1 30/W2 120/W3 90/W4 30/W5
      60/W6 90 s; W6 includes the 30 s idle and second 512 KiB resume); per-session offered caps
      W2 aggregate 2 Mbit/s, W3 shared 4 offered, W4 2 each direction = 4 total, W5 aggregate 4
      shared, W6 shared 4 sequential. Implemented and awaiting independent re-review.
- [x] Gate concurrent normal-namespace/background orchestrator code implemented offline
      (`c1/gate.py`, `c1/package.py`); **not yet validated on the Linux testbed**; sequential
      runner remains NON-GATE only. Offline tests pass; real macvlan/tcpdump capture and
      LightGBM/Fernet end-to-end must be exercised on the authorized host before gate GO.
- [ ] Lead names custodian and independent red team; written independence attestations filed.
- [ ] Testbed preflight proves routed path, per-session capture isolation, candidate launch
      commands, all six workloads' byte integrity, no payload capture, and capture overhead.
- [ ] Full corpus captured to frozen target/minima; privacy scan + package manifest hashes signed.
- [ ] Primary model/thresholds frozen before one-shot holdout scoring; R1/R2 packages issued.
- [ ] Both submissions locked/signed before unblinding; adjudication reviewed and signed.
- [ ] C1 execution authorization separately recorded; until then every artifact stays non-gate.
