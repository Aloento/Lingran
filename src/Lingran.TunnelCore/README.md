# Lingran.TunnelCore

Carrier-neutral reliable-stream tunnel core shared by T1 and (planned) T2. See [shared tunnel core docs](../../docs/en/tunnel-core.md) for the full contract, carrier boundary, selector design and fair TCP weak-network validation plan.

- `ITunnelByteTransport` / `StreamTunnelByteTransport`: a connected reliable byte stream plus half-close and dispose; the carrier owns reliability and congestion control.
- `TunnelProtocol`, `TunnelFlowMuxConnection`, `TunnelFlow`: 10-byte framing, sequential flow ids, per-flow credit and half-close; no per-frame ACK, retransmission, FEC, HARQ, pacing or CC.
- `TunnelClientSession`: TLS 1.3 (injected Stream-to-Stream authenticator), TS1Q admission through `StreamCoreTlsAdmission`, mux start and TcpExit flow open.
- `TunnelSessionServer`: TLS/TS1Q session handling, session/flow limits, TcpExit authorization/connector relay, pooled buffers and counters.

Tests live in `tests/Lingran.TunnelCore.Tests` and run without sockets or TLS. T1 injects its existing `ITlsTcpStreamFactory` and TCP listener; FastTCP can wrap `FastTcpClient.Stream` / `CompleteWritingAsync` / `DisposeAsync` with `StreamTunnelByteTransport` without referencing this project.
