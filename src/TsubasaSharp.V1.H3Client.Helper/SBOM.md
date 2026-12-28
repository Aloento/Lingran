# SBOM — TsubasaSharp.V1.H3Client.Helper (`h3-client`)

Scope: the Go helper executable built from `./cmd/h3-client` in this module at the dependency versions fixed by `go.mod` and `go.sum`. The inventory contains the six third-party Go modules present in the dependency graph of `./cmd/h3-client` as reported by `go list -deps` during validation on 2026-12-28. It does not cover the .NET host, the HTTP/3 server, the operating system or any other package. Module source is not vendored in this repository; the Go toolchain resolves it from a module cache or proxy and `go.sum` records the `h1:` hashes.

| Component | Version | Relationship | License | Evidence |
| --- | --- | --- | --- | --- |
| TsubasaSharp.V1.H3Client.Helper (`tsubasa.example/v1/h3client/helper`) | v1.0.0-dev (unreleased candidate) | This module | AGPL-3.0-only | `go.mod`; repository root `LICENSE` |
| github.com/quic-go/quic-go | v0.67.0 | Direct requirement | MIT | `go.mod`; `licenses/github.com/quic-go/quic-go/LICENSE` |
| github.com/quic-go/qpack | v0.6.0 | Indirect requirement | MIT | `go.mod`; `licenses/github.com/quic-go/qpack/LICENSE.md` |
| golang.org/x/crypto | v0.60.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/crypto/{LICENSE,PATENTS}` |
| golang.org/x/net | v0.64.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/net/{LICENSE,PATENTS}` |
| golang.org/x/sys | v0.50.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/sys/{LICENSE,PATENTS}` |
| golang.org/x/text | v0.44.0 | Indirect requirement | BSD-3-Clause | `go.mod`; `licenses/golang.org/x/text/{LICENSE,PATENTS}` |

The Go 1.27.5 toolchain is a build/test prerequisite (BSD-3-Clause) and is not linked into or distributed with the executable. No native libraries, C/C++ objects or bundled binaries are included; builds use `CGO_ENABLED=0`. `go list -m all` also shows modules used only by upstream tests and by the wider module graph; the SBOM follows the build graph of `./cmd/h3-client` and its explicit requirements. License texts are copied unchanged under `licenses/` and must be refreshed with any version bump.

The machine-readable companion is [sbom.cdx.json](sbom.cdx.json), a static CycloneDX 1.5 document with package URLs, SPDX license identifiers and the dependency edge. It is maintained by hand from the resolved module graph; `go mod verify` and `go list -deps` are the source checks. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Reproduce the dependency list

From this module directory, with Go 1.27.5 and the pinned modules available:

```sh
go mod verify
go list -m -f '{{.Path}} {{.Version}}' all
go list -deps -f '{{if .Module}}{{.Module.Path}} {{.Module.Version}}{{end}}' ./cmd/h3-client | sort -u
```
