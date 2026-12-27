# Third-party notices — TsubasaSharp.V1.Edge.H3

This directory is a Go module inside Tsubasa-Sharp and is distributed under AGPL-3.0-only (see the repository root `LICENSE`). This file records the third-party Go modules linked into the `h3-edge` executable. It is a provenance record, not legal advice; the license texts control.

## Linked Go modules

Versions are fixed by `go.mod` and `go.sum`. The modules are downloaded by the Go toolchain and are not vendored in this repository. Only the six modules below are in the build graph of `./cmd/h3-edge` (verified with `go list -deps`); test-only dependencies of upstream projects are not linked.

| Module | Version | Use | License | License text in this repository |
| --- | --- | --- | --- | --- |
| github.com/quic-go/quic-go | v0.67.0 | QUIC v1/v2 and HTTP/3 transport, RFC 9297 datagram stream API, the single UDP listener | MIT | [licenses/github.com/quic-go/quic-go/LICENSE](licenses/github.com/quic-go/quic-go/LICENSE) |
| github.com/quic-go/qpack | v0.6.0 | QPACK header compression used by quic-go | MIT | [licenses/github.com/quic-go/qpack/LICENSE.md](licenses/github.com/quic-go/qpack/LICENSE.md) |
| golang.org/x/crypto | v0.60.0 | Transitive dependency required by quic-go | BSD-3-Clause | [LICENSE](licenses/golang.org/x/crypto/LICENSE), [PATENTS](licenses/golang.org/x/crypto/PATENTS) |
| golang.org/x/net | v0.64.0 | Transitive dependency required by quic-go | BSD-3-Clause | [LICENSE](licenses/golang.org/x/net/LICENSE), [PATENTS](licenses/golang.org/x/net/PATENTS) |
| golang.org/x/sys | v0.50.0 | Transitive dependency required by quic-go | BSD-3-Clause | [LICENSE](licenses/golang.org/x/sys/LICENSE), [PATENTS](licenses/golang.org/x/sys/PATENTS) |
| golang.org/x/text | v0.44.0 | Transitive dependency required by quic-go | BSD-3-Clause | [LICENSE](licenses/golang.org/x/text/LICENSE), [PATENTS](licenses/golang.org/x/text/PATENTS) |

Copyright notices: quic-go's license states `Copyright (c) 2016 the quic-go authors & Google, Inc.`; qpack's license states `Copyright 2019 Marten Seemann`; the golang.org/x modules' licenses state `Copyright 2009 The Go Authors` and include a patents grant.

## Build and test toolchain (not linked, not bundled)

| Tool | Version | Use | License | Provenance |
| --- | --- | --- | --- | --- |
| Go | 1.27.5 (pinned in `go.mod`) | Build and test prerequisite for this module | BSD-3-Clause | The Go distribution's `LICENSE`; not redistributed by this repository |

`build.sh` produces a static executable with CGO disabled. It does not fetch anything; a Go installation with the modules available from a module cache or Go module proxy is required. Module integrity is recorded by the `h1:` hashes in `go.sum`; `go mod verify` checks downloaded module files against them.

## What is not included

This module does not link .NET libraries, Kestrel packages, native AWS-LC binaries, the old protocol implementations or any other project dependency. The .NET origin, bearer-store adapter and Fabric adapter described by the integration contract are separate processes or modules with their own notices. See the repository root [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) for the rest of the tree.
