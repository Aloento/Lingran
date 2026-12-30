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
| `c1/common.py` | Frozen workload definitions, alpha grid, non-gate marker helpers, hashing/JSONL |
| `c1/features.py` | Fixed 281-dimensional packet-shape feature extractor; raw-shape and feature allowlists |
| `c1/target.py` | Deterministic synthetic TCP echo/download target and UDP echo target |
| `c1/workloads.py` | W1–W6 generator with rate caps, byte-integrity SHA-256 checks, SOCKS5/direct adapters |
| `c1/normal.py` | Five synthetic normal profiles (web, streaming, bulk, conferencing, api) |
| `c1/capture.py` | tcpdump snaplen-96 wrapper and pure-Python classic-PCAP shape extractor |
| `c1/schedule.py` | Seeded randomized candidate-order blocks, opaque IDs, split assignment, minima check |
| `c1/custody.py` | Development D / blind B packages, label-strip check, custodian-only labels bundle |
| `c1/model.py` | Primary LightGBM trainer, grouped CV, calibration, sealed scoring, cluster bootstrap, R1/R2 adjudication |
| `c1/campaign.py` | Campaign manifest planning; Linux tcpdump tunnel and normal campaign phases |
| `c1/mechanics.py` | NON-GATE synthetic mechanics dry-run + synthetic resource extrapolation |
| `c1/smoke.py` | NON-GATE loopback direct-target smoke for all workloads and normal profiles |
| `c1/cli.py` | train / evaluate / adjudicate command wrappers |
| `tests/test_c1.py` | Unit tests; slow local workload/mechanics tests gated by `C1_SLOW_TESTS=1` |
| `requirements.txt` | Python dependencies (LightGBM + cryptography are required for gate mode, absent on prep host) |
| `campaign-manifest.example.json` | Non-secret campaign manifest template (gate fields included) |
| `HANDOFF-REDTEAM.md` | Custody chain, R1/R2 procedure, denominators/adjudication, attestation checklist |

## Implementation details frozen in code

- **Feature vector**: 281 numeric features, order and digest in `FEATURE_NAMES` /
  `FEATURE_NAMES_SHA256`; no address/port/SNI/ALPN/payload/certificate fields.
  Raw shape rows must have exactly the six allowlisted keys.
- **Window interpretation**: design §5 says trim/pad to the first 30 s observation (or workload cap).
  Code uses a 30 s feature window for all W1–W6 (no workload cap is shorter than 30 s). This means the
  second download of W6 (after the 30 s idle) falls mostly outside the feature window; this
  interpretation must be confirmed by lead before gate capture (amendment if changed).
- **W4 bulk**: payload length is 29 s at 2 Mbit/s per direction (7,250,000 bytes each way) so connect,
  handshake and framing fit within the frozen 30 s max observation cap. W2 caps shared up+down at
  2 Mbit/s; W3/W5/W6 cap total at 4 Mbit/s; W4 uses separate 2 Mbit/s each-direction limiters.
- **Workload target**: all tunnel workloads drive TCP through each candidate documented local
  SOCKS5 listener. Upstream TUN-free `tsubasa-client -listen UDP` is a UDP-only forwarder and is
  NOT substituted for the Linux gate client. Gate upstream requires the official v313.43 Linux
  `yamabiko` SOCKS proxy + `tsubasa-tun -mode server ... -streams` (and verified release
  checksums); S2 uses the clean-archive server and CLI `http3Exit` / `u2Look` profile.
- **Scheduling**: defaults `rounds=15, per_cell_per_round=8` give 4 train + 4 holdout per cell per
  round = 60 train + 60 holdout per candidate/workload (1,440 tunnel sessions target);
  `per_cell_per_round=4` gives the minimum 30 + 30. Normal target 50,000 (30k train /
  10k calibration / 10k holdout), minimum 30k / 6k holdout. Session IDs are opaque hashes and do
  not contain candidate/workload/profile.
- **Custody**: D rows carry binary label, split, anonymized group_id, round and features (no
  candidate/workload/profile identity). B rows carry exactly session_id + extractor metadata +
  features. Custodian-only labels are written outside D/B. Local prep host lacks
  `cryptography`, so dry-runs write plaintext custodian labels marked non-gate only; gate runs
  must use `encrypt=True` with a 32-byte hex key held by the custodian.
- **Primary classifier**: LightGBM CPU deterministic seed with predeclared search space (24
  candidates, 5 grouped-CV folds by training round, selection = mean grouped-CV binary logloss,
  tie-break lexicographic). Threshold recipe: largest observed calibration-negative score whose
  empirical FPR is <= alpha (if zero negatives are allowed, nextafter(max_negative, +inf)); common
  threshold applied to all candidates. Bootstrap: 10,000 cluster replicates, resample rounds with
  replacement then sessions within round, stratified by normal group_id and candidate x workload,
  recomputing calibration thresholds each replicate; lower bound = 5th percentile of Delta.
- **Gate enforcement**: `--gate-requested` refuses fallback models, requires
  `--enforce-minima` and 10,000 replicates, and checks normal calibration >= 6,000, normal
  holdout >= 6,000, total normal >= 30,000, and S2/U2 holdout >= 30 per workload. It does not by
  itself sign a verdict; lead/reviewer must verify corpus, custodian and R1/R2.

## Local commands (NON-GATE)

Run from `eng/anti-detect-c1` on Windows/Linux:

    python -m unittest discover -s tests -v
    C1_SLOW_TESTS=1 python -m unittest discover -s tests -v -k LocalMechanicsTests
    python -m c1.smoke --out <dir> --normal-duration-s 2
    python -m c1.mechanics --out <dir> --scenario positive_control --rounds 8 --per-cell-per-round 2 --normal-total 600 --replicates 500 --search-evals 8 --tag pilot-nongate
    python -m c1.mechanics --out <dir> --scenario null_control   (same flags)
    python -m c1.campaign plan --manifest <manifest.json> --out <plan-dir>
    python -m c1.cli train --dev <D/features.jsonl> --out <model-dir> --search-evals 24
    python -m c1.cli evaluate --model-dir <model-dir> --dev <D/features.jsonl> --blind <B/features.jsonl> --custodian-labels <custodian-only/holdout-labels.sealed.json> --out <eval-dir> --replicates 10000 --enforce-minima --gate-requested
    python -m c1.cli adjudicate --dev <D/features.jsonl> --custodian-labels <...> --sources-json <sources.json> --out <adjudication.json>

The local prep host has no LightGBM and no cryptography; mechanics dry-runs therefore used
`sklearn_hist_gbdt_nongate_fallback` (`gate_eligible=false`) and plaintext non-gate custodian
labels. The primary LightGBM and encrypted-custody code paths are present but must be installed
and exercised on the Linux gate host.

## Gate-host execution (not yet run)

    python -m c1.campaign plan --manifest <manifest.json> --out <plan-dir>
    python -m c1.campaign run-tunnel --manifest <manifest.json> --out <capture-tunnel> --plan-dir <plan-dir>
    python -m c1.campaign run-normal --manifest <manifest.json> --out <capture-normal> --plan-dir <plan-dir>

The campaign runner requires Linux/POSIX, tcpdump (root or passwordless sudo), a routed capture
host/interface, a manifest-supplied per-session BPF filter and declared isolation mechanism
(per-session netns or equivalent). It starts candidate launch commands if provided, waits for
their SOCKS5 proxies, captures one session at a time, extracts only raw shape records, deletes
temporary PCAPs unless audit retention is enabled, and writes integrity/capture metadata.
Sequential normal capture is implemented; the gate design additionally requires other normal
profiles running alongside as background load and per-session namespace attribution; that
orchestration and the Linux upstream client provenance still need the dedicated testbed.

## Honest status and resources

- Ran locally (Windows 10, Python 3.14, direct loopback target; NO real tunnel candidate):
  unit tests, all six workloads W1–W6 completed with byte-integrity checks, five normal profiles
  completed, synthetic positive-control and null-control mechanics dry-runs, pcap parser fixture.
- NOT run locally: real S2 server/CLI evidence, real U2/U1 yamabiko tunnel captures, tcpdump
  gateway capture, LightGBM training, encrypted custody, 10k-replicate full-C1 bootstrap,
  independent R1/R2. The design rates GitHub Actions unsuitable for C1 capture (ephemeral
  runners, shared network, 6 h job limit, no persistent custodian/blind host); use dedicated
  Linux VMs/cloud or A1 only if lead later authorizes and confirms non-interference.
- Honest full-C1 resources unchanged: 2–3 Linux VMs (client/server routed path + capture gateway,
  4–8 vCPU, 16–32 GB RAM, 100 GB disk each), training host 8–16 vCPU/32 GB RAM, isolated
  red-team VM; ~100 GB disk + ~100 GB transfer budget; ~5–7 working days after approvals.
  Target tunnel sessions 1,440; normal 50,000 (min 30,000, 6,000 holdout).
- The independent red-team handoff plan is in `HANDOFF-REDTEAM.md`; custodian, red-team
  identity, host/budget, official upstream Linux hashes and S2 archive hash still require lead
  approval before any gate capture.
