# StreamCore performance lab (perf-explorer, 2026-12-31)

Local-only C# microbenchmarks and analytic models supporting
`tmp/v1.0.0-run/reports/lingran-speed-exploration-20261231.md`.

- Not product code; not referenced by any solution or product project.
- Links `Gf256.cs` and `OwnFecBlock.cs` read-only from the StreamCore engine source
  (`src/Lingran.StreamCore` once the StreamCore product branch is merged; override with
  `-p:StreamCoreRoot=<path>` to use an isolated worktree snapshot). No product files are modified.
- No A1, no network, no push was used for these measurements.

## Run

```powershell
$dotnet = 'C:/Users/Aloento/.dotnet/dotnet.exe'
$lab = '<repo>/eng/perf-explorer/StreamCorePerfLab'
& $dotnet build $lab/StreamCorePerfLab.csproj -c Release --nologo
& $dotnet $lab/bin/Release/net11.0/StreamCorePerfLab.dll all
# modes: fec | kernel | model | all
```

## Outputs

- `fec`: AVX2 GF(256) encode cost per parity-row count for K=64, symbol=1400.
- `kernel`: original `OwnFecBlock.Recover` versus a vectorized inverse-combination candidate,
  plus `TryCreateRecoveryPlan` cost/allocation per call.
- `model`: exact binomial block model for K=64: direct-failure probability, expected extra
  parity rows/HARQ data symbols, L3 wire/app ratio and app ceiling at 1 Gbps L3 (product wire-v2
  40-byte header + 28-byte IPv4/UDP assumed). This is an analytic model, not A1 evidence.

Raw outputs from the 2026-12-31 run are in the repository-relative
`tmp/v1.0.0-run/reports/lingran-speed-exploration-20261231/` directory.
