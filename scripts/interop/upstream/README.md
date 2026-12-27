# Upstream interoperability harness

This directory measures real-binary interoperability with pinned latest upstream `tsubasa` and
`yamabiko`. It is a test harness only: no upstream source is copied into this repository.
`run.py` builds the pinned upstream commands, generated test drivers and our CLI into a scratch
directory, starts them as real processes, and checks application payloads plus protocol evidence
from their logs.

## Pinned source

- `tsubasa` (`github.com/AFK-in-RL/tsubasa`, `v313.05`): `14fe23b6c97e052e3ea99b532b4bebc17daf7b01`.
- `yamabiko`: `f1d997df287856a0b1fd35ba2fb879c212d7e290`.

These are the `PINNED_TSUBASA` and `PINNED_YAMABIKO` constants in
`scripts/interop/upstream/run.py`, not a property of the `--upstream` path. Moving the pin
is a deliberate edit of those constants together with this README and the pin assertions in
`tests/test_run_commands.py`. `--upstream` selects the checkout to verify; it does not choose a
revision. `--allow-other-upstream` (respectively `--allow-other-yamabiko`) only exists for
experiments with an unpinned checkout and must not be used to claim the pinned matrix.

The runner refuses a different git revision or a dirty checkout. `--allow-other-upstream`,
`--allow-modified-upstream`, `--allow-other-yamabiko` and `--allow-modified-yamabiko` exist only
for experiments; results obtained with them are not the pinned matrix.

The default shared scratch directory is the repository's ignored `tmp` directory when this
checkout is a linked worktree below `tmp/worktrees`; otherwise it is `tsubasa-interop-tmp` under
the OS temp directory. Checkouts default to `upstream-research/tsubasa` and
`upstream-research/yamabiko` below that shared directory. Only checkouts needed by the selected
scenarios are verified and built. In a main checkout the defaults do therefore not point at
`tmp/upstream-research`; pass `--upstream PATH` or `--yamabiko PATH` explicitly for those
checkouts.

Generated Go driver sources are written at run time into the work directory and compiled against
the pinned checkout through a `replace` directive; no upstream Go source, C# harness project or
binary is committed. Defaults for the work directory and the log directory are
`interop-latest-work` and `interop-latest-logs` under that same shared scratch directory; pass
`--work-dir` and `--log-dir` explicitly to keep them elsewhere. Nothing is built into an
upstream checkout.

## Prerequisites

- .NET SDK with the `net11.0` target (`Directory.Build.props`).
- Go on `PATH`, or `--go PATH`. A standalone Go toolchain is auto-detected under the system
  temp directory's `tsubasa-gvisor-go/go/bin`.
- Python 3 (standard library only) and `git`.
- Real TUN VPN scenarios: Linux root with `iproute2`, `/dev/net/tun`, network-namespace support
  and, for our tun client, `unshare --mount` (the harness creates veth pairs and one or two
  network namespaces). Windows lacks the namespaces this harness uses, so those scenarios skip.
- Fake-TCP over IPv6 needs IPv6 loopback plus root (Linux) or Administrator rights plus WinDivert
  (Windows). Without them the fake-TCP scenarios skip.

## Run

```bash
python scripts/interop/upstream/run.py --list
SCRATCH="${TMPDIR:-${TEMP:-/tmp}}/tsubasa-interop"
python scripts/interop/upstream/run.py \
  --upstream tmp/upstream-research/tsubasa \
  --work-dir "$SCRATCH/work" --log-dir "$SCRATCH/logs" \
  --scenario streams-driver-udp-upstream-to-our-server
python scripts/interop/upstream/run.py \
  --upstream tmp/upstream-research/tsubasa \
  --work-dir "$SCRATCH/work" --log-dir "$SCRATCH/logs" \
  --scenario vpn-rawip-driver-icmpv4-to-our-gateway
```

Useful options:

- `--scenario NAME` (repeatable; omitted runs every scenario); `--list`, `--list-roles`.
- `--no-build`: reuse artifacts in `--work-dir`; fail if any are missing.
- `--try-provisional`: run candidate argv for roles marked `awaiting-contract`; options missing
  from our CLI's `--help` are still reported as failures before any process starts. The current
  role table has no such roles; the mechanism stays for later CLI changes.
- `--strict`: treat SKIP as a non-zero outcome.
- `--echo-timeout` (30 s), `--base-bytes` (2048), `--stream-bytes` (131072),
  `--datagram-bytes` (512, max 1200), `--datagram-count` (8).
- `--work-dir`, `--log-dir`, `--dotnet`, `--go`, `--upstream`, `--yamabiko`.

Each run writes `<log-dir>/interop-<timestamp>-<pid>/` with one
`<scenario>--<label>.log` per child process, generated gateway configs, client profiles, service
state files, `build.log`, `summary.txt` and `results.json`. Exit code is 0 when no scenario
failed (with `--strict`, only when nothing was skipped), 1 when at least one scenario failed, 2 for
a harness error.

## Result model

Every scenario ends as PASS, FAIL or SKIP and records a detail string with the evidence it read.

- FAIL `blocked: missing-feature [role]` or `blocked: awaiting-contract [role]`: our CLI has no
  wired implementation of that side yet. This is a failure, not a skip.
- FAIL `our CLI '<cmd> --help' does not list ...`: our parser does not accept the role's argv.
- SKIP is reserved for missing privileges or platform facilities, and only after the role and
  option preflight passed (TUN network namespaces, IPv6/WinDivert, a non-loopback host IPv4).
- PASS requires the exact echoed payload or a verified echo count, the expected our-side and
  upstream log markers, and a clean capability mask (stream scenarios). Missing markers are
  listed explicitly.

Capability checks (`parsing.py`): every negotiated `caps=0x...` line in our CLI log must contain
the required public bits; a mask with any bit >= 32 or a reserved public bit fails. When our side
logs no negotiated line and the role is a server, its advertised `capabilities=0x...` mask is
checked instead; a negotiated `caps=` line, when present, is authoritative. Required bits for the
stream scenarios (the required subset): `CapPq | CapStream | CapDatagram | Cap310 | Cap312` = `0x8199`. Default unified streams also offer and negotiate CapWaits, CapDatagramPacket and CapProbed, giving `0x2c8199`.
v313.05's `CapTwoKeys`, `CapAlong`, `CapWaits`, `CapDatagramPacket`, `CapAnyCut` and
`CapProbed` bits are implemented public bits and are allowed when negotiated. Scenarios that
exercise them check them explicitly; the baseline masks do not require them globally. The Look
rest scenarios additionally require `CapBack` for our client. With default Look rest settings,
first-contact negotiation is `0x3c9199` (the stream base plus CapBack and CapAnyCut; CapTwoKeys
is masked until learned) and a later contact negotiates `0x3d9199`.

Raw-IP VPN scenarios are not capability-mask scenarios. The generated upstream driver asserts that
the pinned `relay.NewPacketClient` did not negotiate streams or datagrams, the gateway must log its
`latest-server` readiness line with `transport=udp streams=False`, and the `serve` state file must
report `state=running` with schema
`tsubasa-sharp.service-state`.

Negative checks: our CLI logs in every scenario are scanned for the legacy protocol markers
`tsms`, `tsms/1`, `tslv`, `tslv/1`; finding one fails the scenario. Capability masks reject any
bit >= 32 and any reserved public bit.

## Roles (`cli_contract.py`)

Our-side commands are adapted in one table so a CLI change is a one-file edit. Status values:

- `supported`: argv verified against our current parser.
- `awaiting-contract`: candidate argv for a feature whose CLI surface or runtime is still being
  wired. Scenarios FAIL by default; `--try-provisional` attempts the candidate.
- `missing`: no argv exists yet; scenarios FAIL with `blocked: missing-feature`.

| Role | Status | Argv (placeholders filled per scenario) |
| --- | --- | --- |
| `streams-server` | supported | `relay --listen {listen} --password {password} --carrier udp --pq require` |
| `streams-client` | supported | `socks5 --listen {listen} --server {server} --password {password} --protocol socks5 --pq require` |
| `streams-server-look` | supported | `relay --listen {listen} --password {password} --carrier udp --pq require --look quic --look-site {look_site}` |
| `streams-client-obfs` | supported | `socks5 --listen {listen} --server {server} --password {password} --protocol socks5 --pq require --obfs` |
| `streams-client-obfs-tls` | supported | same as `streams-client-obfs`, with `--obfs-prefix tls` |
| `streams-client-look` | supported | same as `streams-client`, with `--look quic --look-name {look_name}` |
| `streams-client-paths` | supported | same as `streams-client`, with `--paths {paths}` |
| `streams-client-look-paths` | supported | same as `streams-client-look`, with `--paths {paths}` |
| `streams-server-faketcp` | supported | `relay --listen {listen} --password {password} --carrier fake-tcp --pq require` |
| `streams-client-faketcp` | supported | `socks5 --listen {listen} --server {server} --password {password} --protocol socks5 --carrier fake-tcp --pq require` |
| `vpn-gateway` | supported | `serve --config {config} --state-file {state_file}` |
| `vpn-client` | supported | `tun --profile {profile} --password {password} --interface {interface} --address {address} --ipv6 {ipv6} --linux-dns-backend resolvconf --control --run-seconds {run_seconds}` |

`python scripts/interop/upstream/run.py --list-roles` prints this table. The gateway config is a
strict `tsubasa-sharp.server.config` v4 server document (`mode: server`, transport `udp`,
streams disabled for the raw-IP-only scenarios, and an empty `peers` list) and the client profile a
strict `tsubasa-sharp.client-profile` v1 document, both generated by `run.py`.

## Scenarios

| Family | Scenarios | What runs |
| --- | --- | --- |
| Streams, upstream -> ours | `streams-driver-tcp-upstream-to-our-server`, `streams-driver-udp-upstream-to-our-server` | generated `interop-stream-client` (pinned `relay.NewClient`, `OpenStream` / `OpenUDP`) -> our `relay` streams server -> TCP/UDP echo |
| Yamabiko | `streams-yamabiko-tcp-upstream-to-our-server`, `streams-yamabiko-udp-upstream-to-our-server` | pinned `yamabiko` in headless SOCKS5 mode (`socks-listen`, no adapter, no admin): CONNECT and UDP ASSOCIATE -> our `relay` -> TCP/UDP echo |
| Streams, ours -> upstream | `streams-our-client-tcp-to-upstream-server`, `streams-our-client-udp-to-upstream-server` | our `socks5` client -> generated `interop-relay-server` (pinned `relay.NewServer` with `Streams: true` and a loopback dialer) -> TCP/UDP echo |
| Obfuscation, upstream -> ours | `streams-obfs-driver-tcp-upstream-to-our-server`, `streams-obfs-driver-udp-upstream-to-our-server`, `streams-obfs-tls-driver-tcp-upstream-to-our-server`, `streams-obfs-tls-driver-udp-upstream-to-our-server` | pinned client with the default random prefix or `ObfsPrefix=tls` -> our auto-detecting relay -> TCP/UDP echo |
| Obfuscation, ours -> upstream | `streams-obfs-our-client-tcp-to-upstream-server`, `streams-obfs-our-client-udp-to-upstream-server`, `streams-obfs-tls-our-client-tcp-to-upstream-server`, `streams-obfs-tls-our-client-udp-to-upstream-server` | our `--obfs` client with random or TLS prefix -> pinned auto-detecting relay -> TCP/UDP echo |
| QUIC Look | `streams-look-driver-tcp-upstream-to-our-server`, `streams-look-driver-udp-upstream-to-our-server`, `streams-look-our-client-tcp-to-upstream-server`, `streams-look-our-client-udp-to-upstream-server` | LookName `example.com` and `--look quic` in both directions, TCP streams and UDP datagrams |
| Look rest/Back | `streams-look-rest-driver-upstream-to-our-server`, `streams-look-rest-our-client-to-upstream-server` | after the first TCP echo, idle 32 s, then resume with a second TCP echo; our server/client must show `look Back resumed session=` and our client must negotiate `CapBack` |
| Multipath | `streams-multipath-driver-upstream-to-our-server`, `streams-multipath-driver-look-upstream-to-our-server`, `streams-multipath-our-client-to-upstream-server`, `streams-multipath-look-our-client-to-upstream-server` | `Paths=3` / `--paths 3`, plain UDP and Look; upstream driver `PATHS` or our server must prove three open paths with at least one carrying traffic |
| Fake-TCP IPv6 | `faketcp-ipv6-streams-upstream-to-our-relay`, `faketcp-ipv6-streams-our-client-to-upstream-relay` | pinned driver `-transport faketcp` over `[::1]` -> our `relay --carrier fake-tcp`, and our `socks5 --carrier fake-tcp` -> pinned relay server driver `-transport faketcp`; privilege-gated |
| Raw-IP VPN, upstream client | `vpn-rawip-driver-icmpv4-to-our-gateway`, `vpn-rawip-driver-icmpv6-to-our-gateway`, `vpn-rawip-driver-udp-to-our-gateway`, `vpn-rawip-driver-two-clients-to-our-gateway` | generated `interop-rawip-client` (pinned `relay.NewPacketClient` with a userspace raw-IP `PacketIO`) -> our `serve` gateway: ICMPv4/ICMPv6 echo to local gateway addresses, UDP forwarding to a non-loopback host echo, and two declared clients exchanging UDP through the client-to-client hub |
| Raw-IP VPN, real TUN | `vpn-upstream-tun-client-to-our-gateway`, `vpn-our-tun-client-to-upstream-tun-server`, `vpn-multi-client-upstream-to-our-gateway` | Linux netns: pinned `tsubasa-tun -mode client` -> our `serve` gateway; our `tun` (with a private bind-mounted resolv.conf) -> pinned `tsubasa-tun -mode server`; two pinned tun clients exchanging UDP through our gateway hub; privilege/platform-gated |
| Negative | `negative-streams-client-against-packet-only-upstream` | our streams client against real packet-only `tsubasa-server`: it must exit non-zero before listening, negotiate only `CapPq` (no CapStream), deliver no echo, and no legacy fallback markers may appear |

The stream and raw-IP drivers print machine-readable `RESULT ...` lines and `INTEROP PASS`; the
relay server driver prints `READY udp=<addr> streams=true`; the raw-IP responder prints
`READY responder=<ip>`. Thread emitters, a TCP echo server, a UDP echo server and a small SOCKS5
client (CONNECT and UDP ASSOCIATE) are implemented in `run.py` with the standard library.

`drivers.py` holds the three generated Go drivers. They import the pinned module by path:
`interop-stream-client` uses `relay.NewClient` plus `StreamsAvailable`, `OpenStream` and
`OpenUDP`; `interop-relay-server` uses `relay.NewServer` with `Streams: true`, a loopback dialer
and `relay.ListenWire` (UDP or fake-TCP); `interop-rawip-client` uses
`relay.NewPacketClient` with its own raw-IP `PacketIO`, declaring its inner prefix so our gateway
accepts the packets. Multi-datagram UDP payloads are capped at 1200 bytes because upstream allows
one datagram per packet.

The stream client driver reports `HANDSHAKE ...` (`obfs_prefix`, `look`, `look_name`, `paths`,
`rests`) and a final `PATHS total=<n> active=<n> active_ids=<ids> active_sent=<n>`. A multipath
run fails unless all `paths` are open, at least one is active, and an active path has sent
traffic. For our-client multipath runs the oracle is the pinned upstream relay's throttled
`paths (* carries traffic):` log line: the harness waits up to 12 s for it to report all
requested paths. This is distinct from the required subset `0x8199`: a default plain stream session negotiates
`0x2c8199`. A first-contact resting Look session negotiates `0x3c9199` (stream base plus CapBack and
CapAnyCut, without CapTwoKeys until learned); later contact negotiates `0x3d9199`, and the rest scenarios require CapBack.
The Look rest scenarios take at least 32 s of idle each; allow roughly 70 s for both. The upstream-to-our-server Look
scenarios point our relay at a local UDP echo as the site shape. Our-client Look scenarios use
the pinned upstream relay, which resolves the real `example.com:443` for that shape; a network
without access to that name will fail those scenarios rather than silently pass.

The multipath Look our-client scenario (`streams-multipath-look-our-client-to-upstream-server`)
applies the full-path assertion: the SOCKS echo must succeed with `--look quic --paths 3`,
upstream must report all requested paths as open, and at least one must carry traffic.
A partial path count fails the scenario.

Carry/along and raw-IP-with-streams scenarios are outside this harness. Candidate upstream APIs are
`relay.NewCarryPort`, `relay.NewCarriedClientVia` and `relay.NewCarrier`; our CLI exposes
`--next`, `--carry-listen` and `--via`. Adding a carry family needs a role in
`cli_contract.py`, a driver mode in `drivers.py` plus a server-side carry/along oracle, and
scenarios in `run.py`.

## v313.05 feature smoke matrix

The full suite is 34 scenarios. A representative real-binary smoke run after the existing
baseline cases is:

```bash
python scripts/interop/upstream/run.py --upstream tmp/upstream-research/tsubasa \\
  --work-dir "$SCRATCH/work-expand" --log-dir "$SCRATCH/logs-expand" \\
  --scenario streams-obfs-tls-driver-tcp-upstream-to-our-server \\
  --scenario streams-obfs-tls-driver-udp-upstream-to-our-server \\
  --scenario streams-obfs-tls-our-client-tcp-to-upstream-server \\
  --scenario streams-obfs-tls-our-client-udp-to-upstream-server \\
  --scenario streams-look-driver-tcp-upstream-to-our-server \\
  --scenario streams-look-our-client-udp-to-upstream-server \\
  --scenario streams-look-rest-our-client-to-upstream-server \\
  --scenario streams-multipath-driver-upstream-to-our-server \\
  --scenario streams-multipath-driver-look-upstream-to-our-server \\
  --scenario streams-multipath-our-client-to-upstream-server \\
  --scenario streams-multipath-look-our-client-to-upstream-server
```

On a fresh work directory omit `--no-build` for the first run (or add `--no-build` only when
reusing artifacts previously built from the same pin and source). `--list` prints the
authoritative scenario names. On this Windows host use the explicit Go and .NET paths when they
are not on `PATH`: the standalone Go under the temp `tsubasa-gvisor-go/go/bin` and
`%USERPROFILE%/.dotnet/dotnet.exe`.

## Self-tests

```bash
python -m unittest discover -s scripts/interop/upstream/tests -v
python -m py_compile scripts/interop/upstream/run.py scripts/interop/upstream/parsing.py scripts/interop/upstream/cli_contract.py scripts/interop/upstream/drivers.py
```

The pure-Python tests cover capability parsing and mask validation, role argv construction and
help-option matching, generated driver sources, gateway config and client profile builders, tun
control-event checks, raw-IP evidence parsing, netns setup commands and the tun netns wrapper,
scenario selection, SOCKS5/UDP/TCP helper behaviour on loopback, result parsing and
summary/exit-code logic. They need no upstream checkout and start no Go/dotnet process.

## Boundaries

Results cover only loopback and the local host with the settings each scenario records.
Unavailable privileges are reported as SKIP, and features our CLI does not implement are reported
as FAIL: neither is a pass. The harness does not measure lossy/high-latency behaviour, throughput,
or upstream WinDivert/WinTun capture.
