# Vendored Meziantou.Framework.MsQuic (MIT)

This project is a vendored, modified copy of Meziantou.Framework.MsQuic 1.0.4.
Upstream: https://github.com/meziantou/Meziantou.Framework, path
`src/Meziantou.Framework.MsQuic`, commit `10d1514a62e375d7ce0c259085506734648cf18c`.
Original copyright (c) Gerald Barre. The upstream MIT license text is in `LICENSE` and
is also shipped by `src/Lingran.MsQuic/LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt`.

The fork exists because the 1.0.4 wrapper does not expose the MsQuic receive-window
settings: its private `CreateSettings` starts `IsSetFlags` at 0x080C0000 and has no
fields for `StreamRecvWindowDefault`, `StreamRecvBufferDefault` or
`ConnFlowControlWindow`. The public types, namespaces and their wire behavior are
unchanged from upstream except for the additions below.

Changes relative to upstream 1.0.4:

- `MsQuicConnectionOptions` gains nullable `StreamReceiveWindowBytes`,
  `StreamReceiveBufferBytes` and `ConnectionFlowControlWindowBytes` properties.
  `null` (the default) leaves the MsQuic setting unset, so behavior is identical to
  upstream. Non-null values set the matching `QUIC_SETTINGS` field and IsSet bit.
- `Interop/QuicSettings.cs` adds the explicit-layout fields at offsets 48, 52 and 56
  and their IsSet flags (bits 6, 7 and 8: 0x40, 0x80 and 0x100).
- `Interop/MsQuicConfiguration.CreateSettings` applies the three settings before
  `ConfigurationOpen` (and therefore before `ConnectionStart`) and is `internal`
  instead of `private` so unit tests can inspect the produced struct.
- New `MsQuicReceiveWindowLimits` exposes the validation bounds (stream window and
  connection window: power of two, 4 KiB..64 MiB and 4 KiB..256 MiB; stream receive buffer:
  4 KiB..16 MiB).
- The project file sets `<LangVersion>preview</LangVersion>` because upstream 1.0.4 uses the
  preview `safe` field modifier; the modifier is kept unchanged. The `MsQuicSafeHandle`
  constructor is marked `unsafe` because its pointer-typed `_close` argument is assigned there
  and the compiler (CS9363) requires an unsafe context for that assignment under the same rules.
- `MsQuicReceiveBuffer` rents its 4..64 KiB receive segments from `ArrayPool<byte>.Shared` and
  returns them once fully read or cleared, instead of allocating a fresh managed array for each
  receive callback. Byte layout, accounting and the 256 KiB backpressure threshold are unchanged.
- `MsQuicStream` keeps one reusable `SendOperation` per stream (one write can be pending) built on
  `ManualResetValueTaskSourceCore<Exception?>`, instead of allocating a send operation, task and
  continuation per write. Cancellation registration is skipped for non-cancelable tokens. The
  `QUIC_BUFFER` descriptor and wire behavior are unchanged.

No native binaries and no other non-C# product code are added by this fork.

Rebuild: `dotnet build src/Meziantou.Framework.MsQuic/Meziantou.Framework.MsQuic.csproj -c Release`.
