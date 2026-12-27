# SBOM — TsubasaSharp.V1.Edge.H3 (`h3-edge`)

Scope: the Go sidecar executable built from `./cmd/h3-edge` in this module at the dependency versions fixed by `go.mod` and `go.sum`. The inventory contains the six third-party Go modules actually present in the dependency graph of `./cmd/h3-edge` and of this module's packages and tests, as reported by `go list -deps` during validation on 2026-12-27. It does not cover the .NET host, the origin, the introspection endpoint, the Fabric adapter or any operating-system packages. Module source code is not vendored in this repository; it is resolved by the Go toolchain in module-cache or proxy form and its `h1:` hashes are recorded in `go.sum`.

| Component | Version | Relationship | License | Evidence |
| --- | --- | --- | --- | --- |
| TsubasaSharp.V1.Edge.H3 (`tsubasa.example/v1/edge/h3`) | v1.0.0-dev (unreleased candidate) | This module | AGPL-3.0-only | `go.mod`; repository root `LICENSE` |
| github.com/quic-go/quic-go | v0.67.0 | Direct requirement | MIT | `go.mod`; `licenses/github.com/quic-go/quic-go/LICENSE` |
| github.com/quic-go/qpack | v0.6.0 | Indirect requirement | MIT | `go.mod`; `licenses/github.com/quic-go/qpack/LICENSE.md` |
| golang.org/x/crypto | v0.60.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/crypto/{LICENSE,PATENTS}` |
| golang.org/x/net | v0.64.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/net/{LICENSE,PATENTS}` |
| golang.org/x/sys | v0.50.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/sys/{LICENSE,PATENTS}` |
| golang.org/x/text | v0.44.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/text/{LICENSE,PATENTS}` |

The Go 1.27.5 toolchain is a build/test prerequisite (BSD-3-Clause) and is not linked into or distributed with the executable, so it is not a component in the machine-readable SBOM below. No native libraries, C/C++ objects or bundled binaries are included. Build uses `CGO_ENABLED=0`.

The machine-readable companion is [sbom.cdx.json](sbom.cdx.json), a CycloneDX 1.5 JSON document with package URLs, SPDX license identifiers and the application-to-component dependency edges. It is intentionally static (no timestamp or random serial number) so that a dependency change produces a reviewable diff in the same commit as `go.mod`/`go.sum`. It is maintained by hand from the resolved module graph, not produced by a scanner; `go list -deps` and `go mod verify` are the source checks.

## Reproduce the dependency list

From this module directory, with Go 1.27.5 and the pinned modules available:

```sh
go mod verify
go list -m -f '{{.Path}} {{.Version}}' all
go list -deps -f '{{if .Module}}{{.Module.Path}} {{.Module.Version}}{{end}}' ./cmd/h3-edge | sort -u
```

`go list -m all` also shows modules that appear only in the wider module graph and are not linked into this executable; the SBOM follows `go list -deps` and the explicit requirements in `go.mod`. License texts are copied unchanged under `licenses/` and must be refreshed with any version bump. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
