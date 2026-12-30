# C1 independent red-team and custody handoff plan (PREPARATION)

Status: implementation preparation; **C1 execution is not authorized**, no real corpus exists,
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
  tunnel train-half; has binary `label`, `split`, anonymized `group_id`, `round` (for grouped CV only),
  extractor metadata and 281 numeric features. No candidate/workload/profile identity, no holdout.
  Optional `raw-shape/` files use only the six allowlisted shape keys.
- **B — blind holdout package** (`blind-B/features.jsonl`): rows contain exactly
  `session_id`, `extractor_version`, `feature_names_sha256`, `features`; opaque session IDs only.
  No label, candidate, workload, profile, round, block or split keys. Optional raw-shape rows
  likewise carry no payload/addresses. `c1.custody.blind_check` fails the build on any violation.
- **Custodian-only bundle** (`custodian-only/holdout-labels.sealed.json`): full mapping of opaque
  session_id to kind/candidate/workload/profile/label/round/block/split/dev_group. In gate mode it
  must be encrypted (Fernet with a 32-byte key held by the custodian; key never in packages or
  repo) and never given to red team until both submissions are locked. Local prep host lacks
  `cryptography` and writes plaintext only for NON-GATE dry-runs.

Handoff includes SHA-256 of every file (`PACKAGE-MANIFEST.json`), row counts, blind label-strip
check, and a signed receipt. Raw PCAPs are deleted after shape extraction unless a limited audit
sample is retained under custodian control.

## 3. R1 — frozen-pipeline reproduction

1. Evaluator freezes trained primary LightGBM model, hyperparameters, seeds, feature extractor
   hash, thresholds and scoring code before any holdout score is computed; sends red team the
   sealed pipeline and B features (no labels/map).
2. Red team runs the frozen pipeline in its own isolated environment on B, producing per-session
   scores JSONL (`session_id`, `score` only). It submits the scores + report + SHA-256
   commitment before unblinding.
3. Evaluator/custodian checks R1 scores match evaluator scores within numerical tolerance
   (default 1e-9; configurable only in approved manifest) and that TPR/FPR/CI reproduction is
   procedurally valid. Any mismatch is a procedural blocker, not a pass.

## 4. R2 — independent blind detector

1. Red team receives only D plus B feature/raw-shape rows and documentation. It may engineer its
   own features/classifier and calibrate on D (binary labels only). It must freeze model,
   thresholds, code and report hash before scoring B.
2. It returns B per-session scores, its own calibration scores for D calibration session IDs
   `(session_id, score)`, method/report and signed attestation. No candidate identity is available.
3. After both evaluator and red-team submissions are locked, custodian unseals labels + candidate
   map. No second attempt on the same holdout; any new holdout requires a new predeclared run.

## 5. Adjudication command and criteria

Prepare `sources.json` (paths relative to working dir are allowed):

    {
      "evaluator": {"scores": "holdout-scores.jsonl", "thresholds": {"0.001": 0.51, "0.010": 0.47}},
      "r1": {"scores": "r1-scores.jsonl", "thresholds": {"0.001": 0.51, "0.010": 0.47}},
      "r2": {"scores": "r2-holdout-scores.jsonl", "calibration_scores": "r2-calibration-scores.jsonl"}
    }

Then:

    python -m c1.cli adjudicate --dev <D/features.jsonl> --custodian-labels <custodian-bundle-or-decrypted> --sources-json sources.json --out adjudication.json --replicates 10000

The adjudicator recomputes thresholds from each source calibration scores where supplied (R2),
or uses the supplied frozen thresholds (evaluator/R1), computes pooled equal-workload TPR,
normal-holdout FPR with Clopper-Pearson 95% intervals, and the cluster-bootstrap one-sided 95%
lower bound of Delta = TPR_U2 - TPR_S2 at alpha 0.001 and 0.01. It also reports R1 maximum
absolute score difference. Signing the verdict remains with lead/reviewer.

Gate effect unchanged: **C1 + red-team clause is satisfied only if primary C1 passes (lower bound
of Delta > 0 at both alpha targets on a valid holdout meeting sampling minima) AND R1 and R2 both
reproduce separation in the same direction at both targets with one-sided 95% CI excluding
equality.** If R2 shows S2 TPR >= U2 TPR, report falsification for the tested population. Missing
or invalid red-team results leave the gate NOT PROVEN/BLOCKED; never a pass.

## 6. Pre-handoff checklist (all still open)

- [ ] Lead approves design/manifest/platform/path, S2 commit + clean archive hash, official
      upstream v313.43 Linux asset + yamabiko checksums, budget and host (not GitHub Actions for
      capture; A1 requires separate lead authorization and capability check).
- [ ] Lead names custodian and independent red team; written independence attestations filed.
- [ ] Testbed preflight proves routed path, per-session capture isolation, candidate launch
      commands, all six workloads' byte integrity, no payload capture, and capture overhead.
- [ ] Full corpus captured to frozen target/minima; privacy scan + package manifest hashes signed.
- [ ] Primary model/thresholds frozen before one-shot holdout scoring; R1/R2 packages issued.
- [ ] Both submissions locked/signed before unblinding; adjudication reviewed and signed.
- [ ] C1 execution authorization separately recorded; until then every artifact stays non-gate.
