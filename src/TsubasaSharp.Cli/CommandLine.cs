using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Carrier;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.Socks5;

namespace TsubasaSharp.Cli;

internal sealed class CommandLineException : Exception
{
    public CommandLineException(string message) : base(message) { }
}

internal sealed record RunOptions(string Command, IPEndPoint Listen, IPEndPoint? Target, string Password, int FecRepairs = 0, int FecGeneration = 16, bool Harq = false, ObfsPrefixStyle? Obfs = null, ReorderConfig? Reorder = null, bool AdaptiveFec = false, bool Control = false, string? ProfileWarning = null, CarrierSelectionMode Carrier = CarrierSelectionMode.Auto, bool SystemProxy = false, string? SystemProxyDataDirectory = null, int Paths = 1, int? Carry = null, PostQuantumPolicy PostQuantum = PostQuantumPolicy.Opportunistic, string? Look = null, string? LookName = null, IPEndPoint? LookSite = null, LookFirstFlightShape? LookShape = null, ProxyProtocolMode Protocol = ProxyProtocolMode.Mixed, string? ProxyUsername = null, string? ProxyPassphrase = null, IPEndPoint? NextHop = null, string? UpstreamPassword = null, bool EnableHopMetrics = false, IReadOnlyList<IPEndPoint>? CarryListens = null, IPEndPoint? Via = null, string? ViaPassword = null, string? CarryPassword = null, IReadOnlyList<IPEndPoint>? ServerEndpoints = null, long? ConnectionWindowBytes = null, long? StreamWindowBytes = null, bool? TailRepair = null, IReadOnlyList<IPEndPoint>? NextHops = null, CarrierSelectionMode? UpTransport = null, TimeSpan? ReportInterval = null, bool CongestionControl = false);

internal static class CommandLine
{
    public static bool IsHelp(string arg) => arg is "-h" or "--help" or "help" or "/?";

    public static bool HasHelpFlag(ReadOnlySpan<string> args)
    {
        foreach (string arg in args)
            if (IsHelp(arg)) return true;
        return false;
    }

    public static void WriteGeneral(TextWriter writer)
    {
        writer.WriteLine("tsubasa-sharp - latest Tsubasa tunnel and proxy tools");
        writer.WriteLine("Usage:");
        writer.WriteLine("  tsubasa-sharp relay --listen HOST:PORT --password PW [--carrier udp|fake-tcp|auto] [--pq auto|require] [--look quic --look-site HOST:PORT [--look-shape PATH]]");
        writer.WriteLine("  tsubasa-sharp socks5 --listen HOST:PORT --server HOST:PORT --password PW [--carrier udp|fake-tcp|auto] [--look quic --look-name NAME] [--report INTERVAL] [--cc on|off] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("  tsubasa-sharp socks5 --profile PATH [--listen HOST:PORT] [--server HOST:PORT] [--carrier udp|fake-tcp|auto] [--look quic --look-name NAME] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("  tsubasa-sharp http --listen HOST:PORT --server HOST:PORT --password PW [--protocol http|mixed|socks5] [--carrier udp|fake-tcp|auto] [--look quic --look-name NAME] [--report INTERVAL] [--cc on|off] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("  tsubasa-sharp http --profile PATH [--listen HOST:PORT] [--server HOST:PORT] [--protocol http|mixed|socks5] [--carrier udp|fake-tcp|auto] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("  tsubasa-sharp tun --profile PATH [--password PW] [--transport udp|faketcp|auto] [--cc on|off] [--obfs-prefix STYLE] [--look-name NAME] [--paths N] [--ipv6 [auto|off|require]]");
        writer.WriteLine("      [--interface NAME] [--mtu N] [--journal PATH] [--wintun-dll PATH] [--address IP] [--ipv6-address IP]");
        writer.WriteLine("      [--linux-dns-backend resolvectl|resolvconf] [--control] [--stop-on-stdin-eof] [--run-seconds N]");
        writer.WriteLine("  tsubasa-sharp tun recover [--journal PATH]          (restore a pending TUN journal; no new tunnel)");
        writer.WriteLine("  tsubasa-sharp version [--json]");
        writer.WriteLine("  tsubasa-sharp --version [--json]                 (same as version --json)");
        writer.WriteLine("  tsubasa-sharp doctor [--json] [--check] [--profile PATH] [--listen HOST:PORT] [--transport udp|tcp] [--recovery [--data-dir PATH]]");
        writer.WriteLine("  tsubasa-sharp status [--json] [--state-file PATH]");
        writer.WriteLine("  tsubasa-sharp settings describe [--json]");
        writer.WriteLine("  tsubasa-sharp profile <list|show|use|delete|import|export|create> [options]");
        writer.WriteLine("  tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT] [--name NAME] [--transport udp|faketcp|auto] [--streams on|off] [--firewall on|off]");
        writer.WriteLine("      [--peer NAME:CIDR[,CIDR...]] [--config PATH] [--uri-file PATH] [--qr-png PATH] [--force] [--json]");
        writer.WriteLine("  tsubasa-sharp serve --config PATH [--state-file PATH] [--windows-service] [--cc on|off] [--firewall on|off] [--tail-repair on|off] [--max-rate RATE] [--workers 1]");
        writer.WriteLine("  tsubasa-sharp share inspect (--uri TEXT | --file PATH) [--json]");
        writer.WriteLine("  tsubasa-sharp share export  (--uri TEXT | --file PATH) [--json]");
        writer.WriteLine("  tsubasa-sharp share qr      (--uri TEXT | --file PATH) [--png PATH] [--terminal] [--json] [--force]   (SECRET OUTPUT)");
        writer.WriteLine("  tsubasa-sharp upgrade --manifest PATH --artifact-dir DIR [--version SEMVER] [--root DIR] [--public-key FILE] [--key-id ID] [--json]");
        writer.WriteLine("  tsubasa-sharp rollback [--root DIR] [--public-key FILE] [--key-id ID] [--json]");
        writer.WriteLine("  tsubasa-sharp rollout (status | recover | bootstrap --version SEMVER --release-dir DIR) [options] [--json]");
        writer.WriteLine("  tsubasa-sharp update check [--feed URL] [--channel CHANNEL] [--asset-kind cli|desktop|installer|apk] [--json]");
        writer.WriteLine("  tsubasa-sharp update download [--feed URL] [--channel CHANNEL] [--asset-kind KIND] [--updates-dir DIR] [--json]");
        writer.WriteLine("  tsubasa-sharp self-update status|check|trigger|keep|rollback|recover|evaluate [options] [--json]");
        writer.WriteLine("      Explicit signed self-update with a dated trial and .before backup; no polling and no built-in trust anchor.");
        writer.WriteLine("      'serve --self-update-*' or TSUBASA_SELF_UPDATE_* enables host recovery, trial confirmation and /v1/update control.");
        writer.WriteLine("  tsubasa-sharp system-proxy <status|enable|disable|recover> [--endpoint HOST:PORT] [--data-dir DIR] [--json]");
        writer.WriteLine("  tsubasa-sharp mesh <init|new|identity|owner|invite|join|status|show|members|record|map|share> [options]   (offline v313.05 mesh core; local identity, membership and share operations)");
        writer.WriteLine("");
        writer.WriteLine("Version prints build/runtime metadata (--version --json is the JSON form);");
        writer.WriteLine("doctor runs offline preflight checks and lists runtime-only/unavailable checks in notRun;");
        writer.WriteLine("  --recovery adds a read-only filesystem check for pending TUN journal / system-proxy restore-ledger files (optional --data-dir); it never restores OS routing, DNS or proxy state;");
        writer.WriteLine("status reports stopped/running/unknown from a service state file with explicit evidence sources.");
        writer.WriteLine("settings describe lists the transport tuning fields shared by profile.json and server.json; --json emits tsubasa-sharp.settings-catalog v1 with bounds, defaults, CLI equivalents and persisted client capabilities.");
        writer.WriteLine("doctor exit codes: 0 all executed checks pass, 1 any executed check fails, 2 usage error;");
        writer.WriteLine("status returns 0 for any reported state (including unknown) and 2 for usage. See command --help for schemas.");
        writer.WriteLine("setup server generates a strict v6 latest-only unified server config (versions 4 and 5 are read): one listener and keyring serve the raw-IP Layer 3 gateway and the upstream stream relay (streams default on; --peer adds named credentials); defaults are FEC generation=16 repairs=2, harq=true, reorder=true,");
        writer.WriteLine("--listen *:PORT (dual-stack IPv4/IPv6), and the first usable non-loopback IPv4 host, else IPv6 host (fallback 127.0.0.1);");
        writer.WriteLine("The config controls allowed client prefixes, client-to-client routing, local gateway addresses, DNS upstreams, IPv4/IPv6 forwarding, upstream streams and session admission limits.");
        writer.WriteLine("text mode prints the secret share URI and terminal QR; --uri-file/--qr-png write secret files; JSON is always secret-free (shareUri=null, containsSecret=false);");
        writer.WriteLine("setup server performs no service install/start, and Windows services use 'serve --windows-service --config PATH';");
        writer.WriteLine("serve runs that unified server (raw-IP gateway plus upstream streams when configured) over the configured latest Transport carrier and maintains a service state file consumed by status;");
        writer.WriteLine("the server config's optional firewall boolean (default true; setup --firewall on|off) enables serve's Linux-only nftables anti-flood table for its listen port; serve --firewall on|off overrides it for that run; Windows and non-Linux hosts are unchanged;");
        writer.WriteLine("serve --max-rate RATE (bits/s, decimal K/M/G/T suffix; off clears) caps aggregate outgoing STREAM wire traffic across clients with bounded fair queues and exposes streamShaper in /v1/status; tuning.maxRateBitsPerSecond stores it in config; raw IP and control packets are never shaped;");
        writer.WriteLine("serve --tail-repair on|off (config tuning.tailRepairEnabled, socks5/http/relay also accept the flag) selects tail repairs for streams; serve --workers N accepts only 1 and refuses parallel SO_REUSEPORT workers before binding;");
        writer.WriteLine("tun and serve accept --cc on|off: the experimental upstream-style per-path congestion controller and pacer is off by default and should be enabled on both peers; serve scopes pacing to each session.");
        writer.WriteLine("socks5 and http also accept --cc on|off (off by default; enable on both the proxy session and serve --cc on) and --report INTERVAL for a measured scorecard; with --control the report goes to stderr so stdout remains JSON-only.");
        writer.WriteLine("tun captures raw IPv4/IPv6 packets through the OS TUN adapter and transports them through the latest UDP or fake-TCP Transport carriers; --ipv6 auto activates IPv6 only after a gateway ICMPv6 reachability probe succeeds;");
        writer.WriteLine("share inspect/export validates a share URI or file and prints only a secret-free description; share qr emits secret QR/PNG intentionally (never in JSON).");
        writer.WriteLine("profile manages saved client profiles in the shared GUI catalog; passwords remain environment-variable references. profile create uses the same recommended/upstream-compatible presets; run 'tsubasa-sharp profile --help' for commands, JSON schemas, and exit codes.");
        writer.WriteLine("setup/serve/share exit codes: 0 success, 1 operational/validation failure, 2 usage error. See each --help.");
        writer.WriteLine("upgrade/rollback/rollout verify signed release manifests, retain a previous release, health-check and auto-rollback; run 'tsubasa-sharp upgrade --help' for systemd unit and stable-link requirements.");
        writer.WriteLine("update check/download verify the ECDSA P-256 signed update feed (tsubasa.update-feed v1), never trust unverified fields, and only stage a hash-verified asset without installing or executing it.");
        writer.WriteLine("update feed URL comes from --feed or TSUBASA_UPDATE_FEED (none is built in or contacted at startup); run 'tsubasa-sharp update --help' for channels, JSON schemas and exit codes.");
        writer.WriteLine("system-proxy applies or restores this machine's manual system proxy through the same platform backend and restore ledger as the desktop app;");
        writer.WriteLine("system-proxy enable requires --endpoint HOST:PORT and keeps the ledger until disable or recover; socks5 --system-proxy applies its bound listener (mixed mode) and http --system-proxy applies its bound HTTP-capable listener once ready, and both restore the original settings on exit.");
        writer.WriteLine("mesh manages offline v313.05 mesh identity, signed certificates/records, the deterministic membership map, invitations and one-use share grants; it never starts a tunnel or hole-punching/dataplane. Run 'tsubasa-sharp mesh --help' for secret handling, commands and JSON schemas; 'mesh --help' exit 0, usage errors 2, operational errors 1.");
        writer.WriteLine("");
        writer.WriteLine("Relay/socks5 provide local proxy servers on the latest authenticated UDP or fake-TCP transport and negotiate");
        writer.WriteLine("public upstream capabilities only: CapPq 0x1, CapStream 0x8, CapDatagram 0x10, Cap310 0x180 (TALLY/AGAIN)");
        writer.WriteLine("and Cap312 0x8000. Cap310 bits 7 and 8 are offered together. Ordinary sessions never advertise the private");
        writer.WriteLine("multiplexing bits or CapCarry/CapHops: an ordinary exit and an inner carried session offer 0x2C8199. A relay started with --next");
        writer.WriteLine("is a middle and offers CapHops 0x40 plus CapCarry 0x20 (0x81f9 with the base bits): socks5/http --hops requests measured");
        writer.WriteLine("current-hop and shifted onward reports, and carried channels/opaque payloads are forwarded to the next hop.");
        writer.WriteLine("A relay with --carry-listen HOST:FIRST-LAST also keeps --listen as an ordinary exit and opens carry listeners on separate UDP");
        writer.WriteLine("ports under --carry-password: the outer session offers Pq|Carry|312 (0x8021), and each authenticated channel runs an inner");
        writer.WriteLine("0x2C8199 session under --password. socks5/http --via HOST:PORT --via-password PW replace --server and reach the final carry");
        writer.WriteLine("listener through an explicit CapCarry outer hop (plain or --obfs UDP, optional --paths extra outer paths; --look, --hops and");
        writer.WriteLine("fake-TCP outer hops are not wired). The inner proxy session negotiates 0x2C8199 and its traffic/keys are end to end. A QUIC or");
        writer.WriteLine("TLS-record look session also offers CapBack 0x1000 by default:");
        writer.WriteLine("after 29 seconds without application activity it rests, and the next stream or UDP flow resumes the same session");
        writer.WriteLine("with a fresh Back look flow. Plain and obfuscated sessions do not rest. Streams use the upstream Tsubasa stream layer and are opened as TCP");
        writer.WriteLine("connections or, for udp: targets, as datagram streams. socks5 binds one mixed no-auth port by default for");
        writer.WriteLine("SOCKS5 CONNECT and HTTP proxy clients; http binds an HTTP-only no-auth port by default (CONNECT, absolute-form HTTP/1.x, keep-alive, chunked bodies and Upgrade/101 passthrough).");
        writer.WriteLine("--protocol mixed|http|socks5 selects the accepted protocol on either command, relaying through that session.");
        writer.WriteLine("Target host names are resolved by the relay, never by the local proxy client. socks5 and http read carrier and lookName from a profile;");
        writer.WriteLine("tun reads server, password environment reference, FEC/HARQ/reorder, carrier and obfsPrefix/lookName from a profile; --obfs-prefix and --look-name override its outer front.");
        writer.WriteLine("");
        writer.WriteLine("Options:");
        writer.WriteLine("  --listen HOST:PORT     Local UDP address to bind (both commands).");
        writer.WriteLine("  --server HOST:PORT[,...] Server endpoint list (socks5/http/tun; 1..16 ordered failover entries, not for relay --next).");
        writer.WriteLine("  --upstream HOST:PORT   Target UDP address for decrypted datagrams (server only).");
        writer.WriteLine("  --password PW          Password; if omitted, TSUBASA_PASSWORD is used.");
        writer.WriteLine("  --profile PATH         (socks5 and http) Load a version-1 client profile; supplies server, obfs prefix, password environment variable, carrier and lookName.");
        writer.WriteLine("  --protocol MODE        socks5 and http: mixed (default for socks5), http (default for http) or socks5. Selects the protocol accepted on --listen.");
        writer.WriteLine("  --control              (socks5 and http) Emit newline-delimited JSON ready/stats/health/stopped events on stdout; logs stay on stderr.");
        writer.WriteLine("  --system-proxy         (socks5 mixed and http) Apply this machine's manual system proxy to the bound listener once the listener and relay session are up; restore the original settings when the session exits.");
        writer.WriteLine("  --system-proxy-data-dir DIR  With --system-proxy: directory holding the restore ledger (default: the shared app-data directory).");
        writer.WriteLine("  --paths N              client and relay --next: open N paths (1..16, default 1) to --server/--via or the first --next hop. Extra paths join over QUIC look, TLS look over fake-TCP, or plain/obfs UDP; relay carry sublinks remain UDP.");
        writer.WriteLine("  --hops                 (socks5 and http) Offer CapHops and ask a relay middle for measured hop reports; exit relays never offer it.");
        writer.WriteLine("  --next HOST:PORT[,...] (relay) Act as a middle toward these ordered next hops (1..16), offering CapHops and forwarding streams, UDP targets and raw IP. A lost onward session tries later hops, then wraps earlier candidates; existing streams are not migrated.");
        writer.WriteLine("  --up-password PW       (relay --next) Credential for the onward session; falls back to --password if omitted.");
        writer.WriteLine("  --up-transport MODE    (relay --next) Onward ordinary session carrier: udp, faketcp (fake-tcp accepted) or auto; default udp. CapCarry forwarding sublinks remain UDP.");
        writer.WriteLine("  --hop DURATION         Rejected: upstream session rotation while streams survive is not implemented. This is not a hop selector; use --next/--server.");
        writer.WriteLine("  --carry-listen HOST:FIRST-LAST (relay) Also serve CapCarry chain clients on UDP ports FIRST..LAST (or a single port), with --listen kept as the ordinary exit.");
        writer.WriteLine("  --carry-password PW    (relay --carry-listen) Chain outer-hop password; differs from --password; falls back to TSUBASA_CARRY_PASSWORD.");
        writer.WriteLine("  --via HOST:PORT        (socks5/http/tun) Reach the final relay through an explicit CapCarry chain at this first UDP hop; replaces --server. Current boundaries: one outer endpoint, plain/obfs UDP only, no Look or CapHops.");
        writer.WriteLine("  --via-password PW      (socks5/http/tun --via) Chain outer-hop password; falls back to TSUBASA_VIA_PASSWORD. Inner password remains --password and must differ.");
        writer.WriteLine("  --conn-window SIZE     socks5/http stream relay: shared connection receive window (default 64MiB, maximum 1GiB). SIZE accepts bytes or K/M/G/KiB/MiB/GiB; an explicit flag overrides profile tuning.");
        writer.WriteLine("  --stream-window SIZE   socks5/http stream relay: per-stream receive window (default 32MiB, maximum 1GiB). Profile tuning seeds a non-default value; a share URI cannot carry profile tuning.");
        writer.WriteLine("  --tail-repair on|off   socks5/http/relay stream tail-repair policy (default on). On sizes repairs behind each stripe from measured loss; off sends repairs only after loss is found. A profile tuning.tailRepairEnabled seeds socks5/http; an explicit flag overrides it.");
        writer.WriteLine("  --report INTERVAL      socks5/http: print a measured link scorecard every INTERVAL (Go duration syntax; 0 disables). It reads real path RTT, queue, variation, wire loss before repair, delivered/rebuilt datagrams and measured throughput; unavailable fields are printed as gaps, not zeros. With --control the card goes to stderr.");
        writer.WriteLine("  --cc on|off            socks5/http: opt into per-path congestion response and a bounded 50 ms application-datagram pacing queue (off by default; server needs serve --cc on). Reliable streams are not paced.");
        writer.WriteLine("  --carry N              (client) Declare the maximum number of paths that may carry traffic at once (0..16, 0 = unlimited).");
        writer.WriteLine("  --obfs                 relay, socks5, http and tun: enable upstream-compatible PSK outer obfuscation on every wire datagram.");
        writer.WriteLine("  --obfs-prefix STYLE    none (random 5-byte prefix, the default for UDP) or tls (17 03 03 + length); omitted follows the wire and never emits TLS headers over UDP.");
        writer.WriteLine("  --carrier MODE         relay, socks5 and http only: udp, fake-tcp or auto (default). Plain auto starts on UDP and, where raw fake-TCP");
        writer.WriteLine("                         support is available, adds a fake-TCP carrier for measured switching/fallback; look and obfuscated auto sessions stay on UDP.");
        writer.WriteLine("                         Explicit fake-tcp selects the plain carrier, or with --look quic the TLS-record look over fake-TCP. Raw fake-TCP needs");
        writer.WriteLine("                         Linux raw sockets or Windows x64 WinDivert as Administrator.");
        writer.WriteLine("  --pq MODE              relay, socks5 and http: latest sessions always require CapPq with the ML-KEM-768 exchange;");
        writer.WriteLine("                         auto (default) and require are accepted, while off is rejected because CapPq is mandatory.");
        writer.WriteLine("  --look quic            relay, socks5 and http only: establish the relay session with the look handshake. UDP uses the");
        writer.WriteLine("                         QUIC look; explicit --carrier fake-tcp uses the TLS-record look over fake-TCP. Replaces --obfs and cannot be combined with it.");
        writer.WriteLine("  --look-name NAME       socks5/http/tun (or a profile): site name used as the SNI of the look ClientHello.");
        writer.WriteLine("  --look-site HOST:PORT  relay: real HTTP/3 site that datagrams without a look handshake of this relay are carried to.");
        writer.WriteLine("  --look-shape PATH      relay with --look quic: schemaVersion 1 calibration JSON whose first valid sample sets the server first-flight datagram sizes, packet classes and padding (default: two 1250-byte datagrams).");
        writer.WriteLine("  -h, --help             Show help; also works after a command name.");
        writer.WriteLine("");
        writer.WriteLine("Readiness and errors go to stderr. Stop with Ctrl+C.");
        writer.WriteLine("Latest transport sessions negotiate CapPq and Cap312. Proxy commands use the upstream stream layer;");
        writer.WriteLine("tun uses the latest raw-IP lanes and the unified serve command hosts raw-IP plus upstream streams by default.");
        writer.WriteLine("UDP listeners auto-detect plain latest packets, per-credential PSK obfuscation and QUIC Look, including named-peer keys.");
        writer.WriteLine("Fake-TCP listeners auto-detect plain signed carriers and TLS-record Look for every shared or named key; obfuscation stays UDP-only.");
    }

    public static void WriteRelay(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp relay --listen HOST:PORT [--password PW] [--carrier udp|fake-tcp|auto] [--pq auto|require] [--look quic --look-site HOST:PORT [--look-shape PATH]] [--next HOST:PORT[,...] [--up-password PW] [--up-transport udp|faketcp|auto] [--paths N]] [--carry-listen HOST:FIRST-LAST --carry-password PW]");
        writer.WriteLine("");
        writer.WriteLine("Binds --listen for the latest authenticated relay transport (password PSK) and negotiates public");
        writer.WriteLine("upstream capabilities CapPq 0x1, CapStream 0x8, CapDatagram 0x10, Cap310 0x180 (TALLY/AGAIN) and Cap312 0x8000.");
        writer.WriteLine("No private TSMS bits are advertised. Ordinary exit relays offer 0x2C8199 without CapCarry or CapHops. With --next this relay is");
        writer.WriteLine("a middle: it offers CapHops (0x40) and CapCarry (0x20), opens one onward session to --next, forwards reliable streams, udp: streams and raw");
        writer.WriteLine("IP payloads, and answers authenticated WantHops fields with its measured onward hop plus the next hop's shifted reports.");
        writer.WriteLine("It also forwards CapCarry bare channel STREAM packets and prefixed DATA payloads between its downstream and onward hops.");
        writer.WriteLine("--next accepts 1..16 comma-separated HOST:PORT entries in order. A lost or unavailable onward session tries");
        writer.WriteLine("later entries, then wraps to earlier candidates; existing streams are not migrated. --up-transport selects");
        writer.WriteLine("udp (default), faketcp or auto for the ordinary onward client only; CapCarry forwarding sublinks remain UDP.");
        writer.WriteLine("--paths N opens N paths to the selected next hop at connection time (1..16; fake-TCP auto selection may not add paths).");
        writer.WriteLine("With --carry-listen HOST:FIRST-LAST and --carry-password PW (distinct from --password; or TSUBASA_CARRY_PASSWORD) this relay");
        writer.WriteLine("keeps --listen as an ordinary exit and adds outer CapCarry listeners on the separate UDP ports FIRST..LAST. An outer");
        writer.WriteLine("session offers CapPq|CapCarry|Cap312 (0x8021); its bare channel STREAM packets or u16-channel-prefixed DATA packets each");
        writer.WriteLine("feed a virtual path of an inner latest session authenticated with --password and offering 0x2C8199. The inner session uses");
        writer.WriteLine("the same TCP/udp: proxy targets as an ordinary exit. Carry outer hops currently support plain or obfuscated UDP only:");
        writer.WriteLine("--look and fake-TCP carry outer hops are not wired; --carry-listen cannot be combined with --next on one process.");
        writer.WriteLine("QUIC and TLS-record look sessions additionally negotiate");
        writer.WriteLine("CapBack 0x1000 and rest after 29 seconds without application activity; a fresh Back look flow resumes the same resting");
        writer.WriteLine("session. Plain and obfuscated sessions never advertise CapBack. Each accepted upstream stream is opened as a");
        writer.WriteLine("TCP connection to host:port or a UDP target for udp:host:port; datagram streams carry the UDP payloads.");
        writer.WriteLine("Domain names are resolved on this relay. No outer FEC or reorder; CapPq is mandatory for latest sessions.");
        writer.WriteLine("A UDP relay auto-detects plain upstream packets, the PSK obfuscation prefix and QUIC look per client.");
        writer.WriteLine("With --look quic --look-site HOST:PORT the UDP relay answers the QUIC look handshake, shapes data as");
        writer.WriteLine("QUIC 1-RTT short headers and carries unrecognized UDP datagrams to the look site (site fallback is UDP only).");
        writer.WriteLine("With --carrier fake-tcp --look quic --look-site HOST:PORT it answers the TLS-record look over fake-TCP and");
        writer.WriteLine("shapes authenticated data as TLS records. Look cannot be combined with --obfs or a disabled post-quantum exchange.");
        writer.WriteLine("With --carrier auto --look quic the relay keeps the QUIC look over UDP only.");
        writer.WriteLine("With --look-shape PATH the first valid sample of a schemaVersion 1 calibration JSON sets the server first-flight");
        writer.WriteLine("datagram sizes, packet classes and padding; the default is two 1250-byte datagrams (Initial with ACK + ServerHello,");
        writer.WriteLine("then Handshake). The sample's per-datagram afterMs values are validated but are not applied as send delays.");
        writer.WriteLine("");
        writer.WriteLine("Carrier selection:");
        writer.WriteLine("  udp       Listen on UDP only. This supports plain upstream, obfuscated and QUIC look clients on the same port.");
        writer.WriteLine("  fake-tcp  Listen on plain raw-TCP fake-TCP only. With --look quic --look-site HOST:PORT it instead answers the TLS-record look over fake-TCP.");
        writer.WriteLine("            Linux x64/arm64 needs root or CAP_NET_RAW/CAP_NET_ADMIN with iptables/nftables; Windows x64 needs an Administrator");
        writer.WriteLine("            process with WinDivert.dll and WinDivert64.sys beside the executable. TLS look has no unauthenticated site fallback.");
        writer.WriteLine("  auto      Default. Serves UDP and, when raw fake-TCP is available, plain fake-TCP carriers on the same endpoint for measured");
        writer.WriteLine("            relay switching and fallback. If raw fake-TCP is unavailable it serves UDP only and logs that fallback. With --look quic it stays on UDP.");
    }

    public static void WriteSocks5(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp socks5 --listen HOST:PORT (--server HOST:PORT | --via HOST:PORT --via-password PW) [--password PW] [--protocol mixed|http|socks5] [--carrier udp|fake-tcp|auto] [--obfs [--obfs-prefix STYLE]] [--look quic --look-name NAME] [--report INTERVAL] [--cc on|off] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("       tsubasa-sharp socks5 --profile PATH [--listen HOST:PORT] [--server HOST:PORT] [--password PW] [--protocol mixed|http|socks5] [--carrier udp|fake-tcp|auto] [--obfs [--obfs-prefix STYLE]] [--look quic --look-name NAME] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("");
        writer.WriteLine("Binds --listen TCP as one mixed no-auth SOCKS5 + HTTP proxy port by default: the first byte 0x05");
        writer.WriteLine("selects SOCKS5 CONNECT; HTTP proxy clients can send absolute-form http:// requests or");
        writer.WriteLine("CONNECT host:port tunnels. Streams always use the upstream Tsubasa stream layer over the latest authenticated");
        writer.WriteLine("UDP or fake-TCP transport, offering public CapPq, CapStream, CapDatagram, Cap310 and Cap312 only.");
        writer.WriteLine("Target host names are resolved");
        writer.WriteLine("only by the relay. SOCKS5 supports IPv4, IPv6 and domain CONNECT targets and RFC 1928");
        writer.WriteLine("UDP ASSOCIATE (FRAG=0, IPv4/IPv6/domain destinations when the relay offers UDP relay); BIND is refused.");
        writer.WriteLine("HTTP/1.1 requests rewrite the request line to origin-form,");
        writer.WriteLine("set Host from the request-target authority, strip hop-by-hop proxy headers, and");
        writer.WriteLine("relay framed request/response bodies, sequential keep-alive requests, informational responses and Upgrade/101 switches.");
        writer.WriteLine("Only HTTP is supported on the proxy port, not HTTPS interception: CONNECT stays opaque and clients negotiate TLS end-to-end.");
        writer.WriteLine("With --protocol http the listener accepts only HTTP; with --protocol socks5 it accepts only SOCKS5.");
        writer.WriteLine("With --obfs, the link to the relay is wrapped in the PSK obfuscation layer.");
        writer.WriteLine("socks5/http --server accepts an ordered comma-separated HOST:PORT list (1..16 entries); profiles may carry the same list in servers[]. Only one relay is active: a failed session tries later servers sequentially, then wraps earlier candidates, and an earlier preferred server is probed for reversion. Existing streams are never migrated. --via requires a single explicit server.");
        writer.WriteLine("With --via HOST:PORT and --via-password PW (or TSUBASA_VIA_PASSWORD), --server is replaced: the local proxy first joins an");
        writer.WriteLine("explicit CapCarry outer session to the chain's first relay using the via password and plain or --obfs UDP (--paths applies");
        writer.WriteLine("to that outer hop and --carrier auto/udp is supported). The inner proxy session under --password, rides in channel 1 and");
        writer.WriteLine("negotiates 0x2C8199 at the final relay started with --carry-listen. --look, --hops and fake-TCP outer hops are not wired with");
        writer.WriteLine("--via yet. The chain password and server password must differ.");
        writer.WriteLine("With --look quic and --look-name NAME the session uses the look handshake: QUIC look over UDP, or");
        writer.WriteLine("TLS-record look when --carrier fake-tcp is explicit (auto look stays on UDP). Look replaces");
        writer.WriteLine("obfuscation and cannot be combined with --obfs. A profile with lookName enables look implicitly.");
        writer.WriteLine("Look always negotiates CapPq (hybrid), and every latest session requires it; --pq auto and require are accepted.");
        writer.WriteLine("Look negotiates CapBack 0x1000 and rests after 29 seconds without open relays or UDP flows. Opening the next");
        writer.WriteLine("stream or flow uses a fresh Back look handshake to resume the same session, keys, counters and paths.");
        writer.WriteLine("");
        writer.WriteLine("Options:");
        writer.WriteLine("  --profile PATH         Strictly load an existing version-1 client profile (Client.Core ProfileStore).");
        writer.WriteLine("                         Supplies --server host/port, the obfs prefix style and the name of the password");
        writer.WriteLine("                         environment variable. Also applies carrier and lookName. --listen then");
        writer.WriteLine("                         defaults to 127.0.0.1:1080. --listen accepts port 0");
        writer.WriteLine("                         for an OS-assigned port (the actual endpoint is reported by --control ready).");
        writer.WriteLine("  --password PW          Use this password instead of the profile environment variable or TSUBASA_PASSWORD.");
        writer.WriteLine("  --protocol MODE        mixed (default): SOCKS5 and HTTP share the port. http: HTTP only. socks5: SOCKS5 only.");
        writer.WriteLine("                         system proxy automation requires an HTTP-capable mode (mixed or http).");
        writer.WriteLine("  --proxy-username NAME  Require this RFC 1929 username for SOCKS5 clients; pair with --proxy-passphrase.");
        writer.WriteLine("                         HTTP proxy requests remain unauthenticated. Requires mixed or socks5 protocol.");
        writer.WriteLine("  --proxy-passphrase VALUE  SOCKS5 passphrase paired with --proxy-username (each 1 to 255 UTF-8 bytes).");
        writer.WriteLine("  --control              Write newline-delimited UTF-8 JSON events to stdout (one flushed object per line).");
        writer.WriteLine("                         Human-readable logs and the profile warning stay on stderr.");
        writer.WriteLine("  --obfs                 Enable PSK obfuscation; a profile with obfsPrefix tls/random enables it implicitly.");
        writer.WriteLine("  --obfs-prefix STYLE    none (random 5-byte prefix, default for UDP) or tls (17 03 03 + length); overrides the profile's obfsPrefix style.");
        writer.WriteLine("  --carrier MODE         udp, fake-tcp or auto; overrides the profile's carrier (default auto). Plain auto starts on UDP and adds a");
        writer.WriteLine("                         fake-TCP carrier for measured switching/fallback when raw support is available; auto look/obfs stays on UDP.");
        writer.WriteLine("                         Explicit fake-tcp is plain fake-TCP, or TLS-record look with --look quic or a profile lookName; both need raw fake-TCP support.");
        writer.WriteLine("  --system-proxy         Apply this machine's manual system proxy to the bound listener after the listener is bound and");
        writer.WriteLine("                         before --control reports ready (wildcard binds are applied as loopback). The shared restore");
        writer.WriteLine("                         ledger is written before the operating-system settings change. The original settings are");
        writer.WriteLine("                         restored when the session exits, including Ctrl+C, relay failure and listener cleanup.");
        writer.WriteLine("  --system-proxy-data-dir DIR  Directory holding the restore ledger when --system-proxy is used (default: the shared");
        writer.WriteLine("                         app-data directory used by the desktop app and the system-proxy command).");
        writer.WriteLine("");
        writer.WriteLine("With --system-proxy, a leftover restore ledger is recovered before the session applies its own endpoint; control ready is emitted after the system proxy is applied;");
        writer.WriteLine("restoring the original settings happens before the listener and relay session are disposed. Without");
        writer.WriteLine("--system-proxy, no operating-system proxy setting is read or changed.");
        writer.WriteLine("  --pq MODE              auto (default) or require: latest sessions always require CapPq with the ML-KEM-768 exchange.");
        writer.WriteLine("  --report INTERVAL      print a measured scorecard every INTERVAL (Go durations; 0 disables). Each card uses observed path RTT, queue, variation and loss before repair, delivered and rebuilt application datagrams, availability and measured rates; unavailable measurements are printed as gaps. With --control cards go to stderr so stdout stays JSON-only.");
        writer.WriteLine("  --cc on|off             off by default: pace application datagrams using measured path rate/RTT/queue with a bounded 50 ms wait and bounded queue (drops when full). Enable on both ends (serve --cc on); streams bypass the application pacer.");
        writer.WriteLine("");
        writer.WriteLine("Precedence: explicit CLI flags override values derived from --profile. --server overrides the");
        writer.WriteLine("profile endpoint, --listen overrides the default bind address, --password PW overrides the profile's");
        writer.WriteLine("password environment variable, --obfs enables obfuscation (a profile tls/random style is used when");
        writer.WriteLine("--obfs-prefix is omitted), and --obfs-prefix overrides the style. Without --profile, obfuscation");
        writer.WriteLine("still requires --obfs and the password falls back to TSUBASA_PASSWORD as before.");
        writer.WriteLine("");
        writer.WriteLine("Profile notes: the password is read only from the environment variable named by the profile");
        writer.WriteLine("(when --password is absent); a missing or empty variable is an error naming that variable.");
        writer.WriteLine("The profile's carrier field selects udp, fake-tcp or auto for the link to the relay; --carrier overrides it. Plain auto adds fake-TCP only when raw support is available.");
        writer.WriteLine("The profile is still validated in full, but its FEC, HARQ and reorder fields do not apply in socks5 stream mode;");
        writer.WriteLine("one warning on stderr names the ignored fields (fecGeneration, fecRepairs, harq, reorder).");
        writer.WriteLine("");
        writer.WriteLine("--control event contract (v=1):");
        writer.WriteLine("  after the mixed SOCKS5 + HTTP proxy listener is bound (and, with --system-proxy, after the system proxy is applied):");
        writer.WriteLine("    {\"v\":1,\"event\":\"ready\",\"command\":\"socks5\",\"listen\":\"HOST:PORT\",\"server\":\"HOST:PORT\"}");
        writer.WriteLine("    listen is the actual bound endpoint; server is the resolved relay endpoint.");
        writer.WriteLine("  immediately after ready and then every 500 ms:");
        writer.WriteLine("    {\"v\":1,\"event\":\"stats\",\"timestampMs\":1740000000000,\"activeConnections\":0,\"totalConnections\":0,\"bytesUp\":0,\"bytesDown\":0}");
        writer.WriteLine("  after each relay liveness probe (periodically while the session is running):");
        writer.WriteLine("    {\"v\":1,\"event\":\"health\",\"peerReachable\":true}");
        writer.WriteLine("  peerReachable is true when the authenticated relay answered a reserved probe stream (a rejection counts).");
        writer.WriteLine("  Activity counters keep arriving when the relay is unreachable; only health reports peer liveness.");
        writer.WriteLine("  best effort at shutdown after the final stats: {\"v\":1,\"event\":\"stopped\"}");
        writer.WriteLine("  timestampMs is Unix epoch milliseconds. These are the only events emitted.");
        writer.WriteLine("  activeConnections = accepted SOCKS5/HTTP proxy connections still open; totalConnections = accepted since start.");
        writer.WriteLine("  bytesUp = payload bytes read from local SOCKS5/HTTP proxy clients and accepted for the tunnel (SOCKS5: after the");
        writer.WriteLine("            handshake; HTTP: rewritten request-head bytes and forwarded client bytes; CONNECT: tunnel bytes after 200).");
        writer.WriteLine("  bytesDown = payload bytes successfully written back to local SOCKS5/HTTP proxy clients (for CONNECT, tunnel bytes).");
        writer.WriteLine("  All counters are taken from one coherent snapshot at each stats event.");
        writer.WriteLine("Without --control, stdout is used only by --report; all other diagnostics go to stderr.");
        writer.WriteLine("");
        writer.WriteLine("Default --listen (without --profile): 127.0.0.1:1080. Non-loopback binds are unauthenticated and print a warning;");
        writer.WriteLine("use firewall rules or a loopback bind on untrusted networks. HTTP idle keep-alive/read timeout defaults to 120 s.");
    }

    public static void WriteHttp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp http --listen HOST:PORT --server HOST:PORT [--password PW] [--protocol http|mixed|socks5] [--carrier udp|fake-tcp|auto] [--obfs [--obfs-prefix STYLE]] [--look quic --look-name NAME] [--report INTERVAL] [--cc on|off] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("       tsubasa-sharp http --profile PATH [--listen HOST:PORT] [--server HOST:PORT] [--protocol http|mixed|socks5] [--carrier udp|fake-tcp|auto] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require]");
        writer.WriteLine("");
        writer.WriteLine("Binds a local ordinary HTTP proxy port (protocol http by default; profile default --listen 127.0.0.1:8080) and carries");
        writer.WriteLine("CONNECT tunnels and plain HTTP/1.x absolute-form requests through an authenticated relay stream.");
        writer.WriteLine("HTTP requests support arbitrary token methods, OPTIONS *, Content-Length and chunked framing,");
        writer.WriteLine("sequential keep-alive on one client connection, 1xx informational responses, HEAD/204/304,");
        writer.WriteLine("Expect: 100-continue, and Upgrade/101 passthrough for WebSocket-style protocols. The proxy");
        writer.WriteLine("does not terminate TLS; CONNECT remains an opaque byte tunnel. Hop-by-hop proxy headers are");
        writer.WriteLine("stripped and strict framing checks reject ambiguous requests. HTTP idling, body stalls and");
        writer.WriteLine("upstream response stalls are bounded by a 120 s idle timeout; the initial handshake is bounded separately.");
        writer.WriteLine("--protocol mixed also accepts SOCKS5 on the same port (first byte 0x05) and --protocol socks5");
        writer.WriteLine("accepts only SOCKS5. --system-proxy applies the bound HTTP/HTTPS system-proxy roles after the");
        writer.WriteLine("listener and relay session are ready; a basic SOCKS5-only mode cannot serve system HTTP/HTTPS roles.");
        writer.WriteLine("On a backend that programs HTTP and SOCKS roles from the same endpoint, use --protocol mixed or socks5");
        writer.WriteLine("with --system-proxy; HTTP-only system proxy automation is rejected there. Optional SOCKS5-only local");
        writer.WriteLine("authentication uses --proxy-username and --proxy-passphrase; HTTP proxy requests remain unauthenticated");
        writer.WriteLine("in mixed mode. Use --protocol socks5 for SOCKS5-only.");
        writer.WriteLine("--control emits JSON ready events with command \"http\"; the remaining profile, carrier, obfs, look,");
        writer.WriteLine("post-quantum and system-proxy options follow the socks5 command. Run");
        writer.WriteLine("'tsubasa-sharp socks5 --help' for detailed profile precedence, --control event fields and restore-ledger notes.");
        writer.WriteLine("Non-loopback binds are unauthenticated and print a warning; bind loopback or firewall the port on untrusted networks.");
    }

    public static RunOptions Parse(string[] args) => Parse(args, name => Environment.GetEnvironmentVariable(name));

    internal static RunOptions Parse(string[] args, Func<string, string?> environment)
    {
        string command = args[0];
        bool isClient = command == "client";
        bool isTunnel = isClient || command == "server";
        bool isLocalProxy = command is "socks5" or "http";
        bool needsTarget = isClient || command == "server" || isLocalProxy;
        string? listen = null;
        string? target = null;
        string? password = null;
        int fecRepairs = 0;
        int fecGeneration = 16;
        bool harq = false;
        bool basic = false;
        bool fecSpecified = false;
        bool reorderEnabled = false;
        int reorderDepth = ReorderConfig.Default.Depth;
        int reorderHoldMs = (int)ReorderConfig.Default.Hold.TotalMilliseconds;
        int reorderLateMs = (int)ReorderConfig.Default.AcceptLate.TotalMilliseconds;
        bool obfsEnabled = false;
        bool prefixSpecified = false;
        ObfsPrefixStyle obfsPrefix = ObfsPrefixStyle.Auto;
        string? profilePath = null;
        bool control = false;
        CarrierSelectionMode? carrier = null;
        ProxyProtocolMode? protocol = null;
        bool systemProxy = false;
        string? systemProxyDataDirectory = null;
        int paths = 1;
        bool pathsSpecified = false;
        int? carry = null;
        PostQuantumPolicy? postQuantum = null;
        string? look = null;
        string? lookName = null;
        IPEndPoint? lookSite = null;
        string? lookShapePath = null;
        LookFirstFlightShape? lookShape = null;
        string? proxyUsername = null;
        string? proxyPassphrase = null;
        IPEndPoint? nextHop = null;
        IReadOnlyList<IPEndPoint>? nextHops = null;
        CarrierSelectionMode? upTransport = null;
        string? upstreamPassword = null;
        bool enableHopMetrics = false;
        IPEndPoint? via = null;
        string? viaPassword = null;
        string? carryListen = null;
        string? carryPassword = null;
        IReadOnlyList<IPEndPoint>? serverEndpoints = null;
        long? connectionWindowBytes = null;
        long? streamWindowBytes = null;
        bool? tailRepair = null;
        TimeSpan? reportInterval = null;
        bool? congestionControl = null;

        static int ParseInteger(string text, string option, int min, int max)
        {
            if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value) || value < min || value > max)
                throw new CommandLineException($"{option}: expected an integer in {min}..{max}, got '{text}'");
            return value;
        }

        static int ParseMilliseconds(string text, string option, int min, int max)
        {
            string digits = text.EndsWith("ms", StringComparison.OrdinalIgnoreCase) ? text[..^2] : text;
            return ParseInteger(digits, option, min, max);
        }

        for (int i = 1; i < args.Length; i++)
        {
            string raw = args[i];
            int equals = raw.IndexOf('=');
            string name = equals >= 0 ? raw[..equals] : raw;
            string? inline = equals >= 0 ? raw[(equals + 1)..] : null;
            string TakeValue()
            {
                if (inline != null) return inline;
                if (i + 1 >= args.Length) throw new CommandLineException($"option {name} requires a value");
                return args[++i];
            }

            switch (name)
            {
                case "--listen":
                    listen = TakeValue();
                    break;
                case "--protocol" when isLocalProxy:
                    protocol = TakeValue().ToLowerInvariant() switch
                    {
                        "mixed" => ProxyProtocolMode.Mixed,
                        "http" => ProxyProtocolMode.HttpOnly,
                        "socks5" => ProxyProtocolMode.Socks5Only,
                        string value => throw new CommandLineException($"--protocol: expected mixed, http or socks5, got '{value}'"),
                    };
                    break;
                case "--protocol":
                    throw new CommandLineException("--protocol is only supported by socks5 and http");
                case "--proxy-username" when isLocalProxy:
                    proxyUsername = TakeValue();
                    break;
                case "--proxy-passphrase" when isLocalProxy:
                    proxyPassphrase = TakeValue();
                    break;
                case "--proxy-username" or "--proxy-passphrase":
                    throw new CommandLineException(name + " is only supported by socks5 and http");
                case "--server" when isClient || isLocalProxy:
                    target = TakeValue();
                    break;
                case "--server" when command == "relay":
                    throw new CommandLineException("relay has no --server option: use --next HOST:PORT[,...] for its ordered onward relay endpoints. A local client names the relay it dials with --server.");
                case "--upstream" when command == "server":
                    target = TakeValue();
                    break;
                case "--password":
                    password = TakeValue();
                    break;
                case "--profile" when isLocalProxy:
                    profilePath = TakeValue();
                    break;
                case "--carrier" when command == "relay" || isLocalProxy:
                    carrier = ParseCarrier(TakeValue(), "--carrier");
                    break;
                case "--carrier":
                    throw new CommandLineException("--carrier is only supported by relay and socks5 (and by a client profile); the direct client/server UDP tunnel is UDP-only");
                case "--pq" when isTunnel || command == "relay" || isLocalProxy:
                    postQuantum = ParsePostQuantum(TakeValue());
                    break;
                case "--pq":
                    throw new CommandLineException("--pq is only supported by client, server, relay and socks5");
                case "--look" when command == "relay" || isLocalProxy:
                {
                    string value = TakeValue().ToLowerInvariant();
                    if (value != "quic") throw new CommandLineException($"--look: expected quic, got '{value}'");
                    look = "quic";
                    break;
                }
                case "--look":
                    throw new CommandLineException("--look is only supported by relay and socks5; the direct client/server UDP tunnel does not use the QUIC look handshake");
                case "--look-name" when isLocalProxy:
                    lookName = TakeValue();
                    break;
                case "--look-name":
                    throw new CommandLineException("--look-name is only supported by socks5 (and by a client profile)");
                case "--look-site" when command == "relay":
                    lookSite = ParseEndpoint(TakeValue(), "--look-site");
                    break;
                case "--next" when command == "relay":
                    nextHops = ParseEndpointList(TakeValue(), "--next");
                    nextHop = nextHops[0];
                    break;
                case "--next":
                    throw new CommandLineException("--next is only supported by the relay command (middle mode)");
                case "--up-transport" when command == "relay":
                    upTransport = ParseCarrier(TakeValue(), "--up-transport");
                    break;
                case "--up-transport":
                    throw new CommandLineException("--up-transport is only supported by relay --next (order of onward carriers: udp, faketcp or auto)");
                case "--up-password" when command == "relay":
                    upstreamPassword = TakeValue();
                    break;
                case "--up-password":
                    throw new CommandLineException("--up-password is only supported by the relay command with --next");
                case "--look-site":
                    throw new CommandLineException("--look-site is only supported by the relay command");
                case "--look-shape" when command == "relay":
                    lookShapePath = TakeValue();
                    break;
                case "--look-shape":
                    throw new CommandLineException("--look-shape is only supported by the relay command");
                case "--control" when isLocalProxy:
                    if (inline != null) throw new CommandLineException("--control takes no value");
                    control = true;
                    break;
                case "--system-proxy" when isLocalProxy:
                    if (inline != null) throw new CommandLineException("--system-proxy takes no value");
                    systemProxy = true;
                    break;
                case "--system-proxy-data-dir" when isLocalProxy:
                    systemProxyDataDirectory = TakeValue();
                    break;
                case "--system-proxy" or "--system-proxy-data-dir":
                    throw new CommandLineException(name + " is only supported by socks5");
                case "--basic" when isTunnel:
                    if (inline != null) throw new CommandLineException("--basic takes no value");
                    basic = true;
                    break;
                case "--fec" when isTunnel:
                    fecSpecified = true;
                    fecRepairs = inline == null ? 1 : ParseInteger(inline, "--fec", 1, 256);
                    break;
                case "--fec-repairs" when isTunnel:
                    fecSpecified = true;
                    fecRepairs = ParseInteger(TakeValue(), "--fec-repairs", 0, 256);
                    break;
                case "--fec-gen" when isTunnel:
                    fecSpecified = true;
                    fecGeneration = ParseInteger(TakeValue(), "--fec-gen", 1, 256);
                    break;
                case "--harq" when isTunnel:
                    if (inline != null) throw new CommandLineException("--harq takes no value");
                    fecSpecified = true;
                    harq = true;
                    break;
                case "--reorder" when isTunnel:
                    reorderEnabled = true;
                    if (inline != null)
                    {
                        if (inline.EndsWith("ms", StringComparison.OrdinalIgnoreCase))
                            reorderHoldMs = ParseMilliseconds(inline, "--reorder", 1, 60000);
                        else
                            reorderDepth = ParseInteger(inline, "--reorder", 1, ReorderBuffer.MaximumCapacity);
                    }
                    break;
                case "--reorder-depth" when isTunnel:
                    reorderEnabled = true;
                    reorderDepth = ParseInteger(TakeValue(), "--reorder-depth", 1, ReorderBuffer.MaximumCapacity);
                    break;
                case "--reorder-hold" when isTunnel:
                    reorderEnabled = true;
                    reorderHoldMs = ParseMilliseconds(TakeValue(), "--reorder-hold", 1, 60000);
                    break;
                case "--reorder-late" when isTunnel:
                    reorderEnabled = true;
                    reorderLateMs = ParseMilliseconds(TakeValue(), "--reorder-late", 0, 600000);
                    break;
                case "--paths" when isTunnel || isLocalProxy || command == "relay":
                    if (!isClient && !isLocalProxy && command != "relay") throw new CommandLineException("--paths is only supported by client transports and relay --next");
                    paths = ParseInteger(TakeValue(), "--paths", 1, ProtocolConstants.MaxPaths);
                    pathsSpecified = true;
                    break;
                case "--conn-window" when isLocalProxy:
                    connectionWindowBytes = ParseByteSize(TakeValue(), name);
                    break;
                case "--stream-window" when isLocalProxy:
                    streamWindowBytes = ParseByteSize(TakeValue(), name);
                    break;
                case "--tail-repair" when isLocalProxy || command == "relay":
                    tailRepair = TakeValue().ToLowerInvariant() switch
                    {
                        "on" => true,
                        "off" => false,
                        string value => throw new CommandLineException($"--tail-repair: expected on or off, got '{value}'"),
                    };
                    break;
                case "--tail-repair":
                    throw new CommandLineException("--tail-repair is only supported by socks5, http and relay");
                case "--report" when isLocalProxy:
                    reportInterval = TunCommand.ParseReportInterval(TakeValue());
                    break;
                case "--report":
                    throw new CommandLineException("--report is only supported by socks5, http and tun clients");
                case "--cc" when isLocalProxy:
                    if (congestionControl is not null) throw new CommandLineException("--cc specified more than once");
                    congestionControl = TakeValue() switch
                    {
                        "on" => true,
                        "off" => false,
                        var value => throw new CommandLineException($"--cc: expected on or off, got '{value}'"),
                    };
                    break;
                case "--cc":
                    throw new CommandLineException("--cc here is only supported by socks5, http, tun and serve");
                case "--hops" when command is "socks5" or "http":
                    enableHopMetrics = true;
                    break;
                case "--hops":
                    throw new CommandLineException("--hops is only supported by socks5 and http clients (relay --next is automatically a middle)");
                case "--hop":
                    throw new CommandLineException("--hop (upstream session rotation duration) is not implemented: rotating a session while streams continue needs new session-handover dataplane support. --hop does not select a hop; use --next/--server for endpoint selection.");
                case "--hop-limit":
                    throw new CommandLineException("--hop-limit is not a current transport setting; use ordered endpoints and path measurements instead.");
                case "--via" when isLocalProxy:
                    via = ParseEndpoint(TakeValue(), "--via");
                    break;
                case "--via":
                    throw new CommandLineException("--via is only supported by socks5 and http clients");
                case "--via-password" when isLocalProxy:
                    viaPassword = TakeValue();
                    break;
                case "--via-password":
                    throw new CommandLineException("--via-password is only supported by socks5 and http clients with --via");
                case "--carry-listen" when command == "relay":
                    carryListen = TakeValue();
                    break;
                case "--carry-listen":
                    throw new CommandLineException("--carry-listen is only supported by the relay command");
                case "--carry-password" when command == "relay":
                    carryPassword = TakeValue();
                    break;
                case "--carry-password":
                    throw new CommandLineException("--carry-password is only supported by the relay command with --carry-listen");
                case "--carry" when isTunnel:
                    if (!isClient) throw new CommandLineException("--carry is only supported by the client");
                    carry = ParseInteger(TakeValue(), "--carry", 0, ProtocolConstants.MaxPaths);
                    break;
                case "--obfs":
                    if (inline != null) throw new CommandLineException("--obfs takes no value; use --obfs-prefix none|tls to select the prefix style");
                    obfsEnabled = true;
                    break;
                case "--obfs-prefix":
                    prefixSpecified = true;
                    obfsPrefix = TakeValue().ToLowerInvariant() switch
                    {
                        "none" or "random" => ObfsPrefixStyle.Random,
                        "tls" => ObfsPrefixStyle.TlsRecord,
                        string style => throw new CommandLineException($"--obfs-prefix: expected none or tls, got '{style}'"),
                    };
                    break;
                default:
                    throw new CommandLineException(name.StartsWith('-')
                        ? $"unknown option '{name}' for {command}"
                        : $"unexpected argument '{raw}'");
            }
        }

        ClientProfile? profile = null;
        if (profilePath != null)
        {
            if (profilePath.Length == 0) throw new CommandLineException("--profile requires a non-empty path");
            try
            {
                profile = new ProfileStore(profilePath).Load();
            }
            catch (ProfileStoreException ex)
            {
                throw new CommandLineException($"--profile '{profilePath}': {ex.Message}");
            }
            catch (ArgumentException ex)
            {
                throw new CommandLineException($"--profile: {ex.Message}");
            }
        }

        if (listen == null && profile != null) listen = command == "http" ? "127.0.0.1:8080" : "127.0.0.1:1080";
        if (string.IsNullOrEmpty(listen)) throw new CommandLineException("missing required option --listen HOST:PORT");
        if (needsTarget && string.IsNullOrEmpty(target) && via == null && profile != null)
        {
            target = profile.ServerHost.Contains(':', StringComparison.Ordinal)
                ? $"[{profile.ServerHost}]:{profile.ServerPort}"
                : $"{profile.ServerHost}:{profile.ServerPort}";
        }
        if (needsTarget && string.IsNullOrEmpty(target) && via == null)
            throw new CommandLineException(isClient ? "missing required option --server HOST:PORT" : command == "server" ? "missing required option --upstream HOST:PORT" : "missing required option --server HOST:PORT");
        if (isLocalProxy && via == null)
        {
            string[] endpointTexts;
            if (target is not null)
            {
                if (!EndpointSpecs.TryParseClientEndpoints(target, out EndpointSpec[] parsed, out string parseError))
                    throw new CommandLineException("--server: " + parseError);
                endpointTexts = parsed.Select(endpoint => endpoint.ToString()).ToArray();
            }
            else
            {
                endpointTexts = profile!.GetServerEndpoints().Select(endpoint => endpoint.ToString()).ToArray();
            }
            serverEndpoints = endpointTexts.Select(text => ParseEndpoint(text, "--server")).ToArray();
        }
        if (password == null)
        {
            password = profile != null ? environment(profile.PasswordEnvironmentVariable) : environment("TSUBASA_PASSWORD");
        }
        if (string.IsNullOrEmpty(password))
        {
            throw new CommandLineException(profile != null
                ? $"missing password: environment variable {profile.PasswordEnvironmentVariable} named by profile '{profile.Name}' is not set or empty (or pass --password PW)"
                : "missing password: pass --password PW or set TSUBASA_PASSWORD");
        }

        if (profile != null)
        {
            if (isLocalProxy && profile.Tuning is { } profileTuning)
            {
                connectionWindowBytes ??= profileTuning.ConnectionWindowBytes;
                streamWindowBytes ??= profileTuning.StreamWindowBytes;
                tailRepair ??= profileTuning.TailRepairEnabled;
            }
            if (profile.LookName is { } profileLookName)
            {
                look ??= "quic";
                lookName ??= profileLookName;
            }
            ObfsPrefixStyle? profileObfs = profile.ObfsPrefix switch
            {
                ObfsPrefix.Tls => ObfsPrefixStyle.TlsRecord,
                ObfsPrefix.Random => ObfsPrefixStyle.Random,
                _ => null,
            };
            if (profileObfs != null)
            {
                obfsEnabled = true;
                if (!prefixSpecified) obfsPrefix = profileObfs.Value;
            }
        }

        if (systemProxyDataDirectory != null)
        {
            if (!systemProxy)
                throw new CommandLineException("--system-proxy-data-dir requires --system-proxy");
            if (string.IsNullOrWhiteSpace(systemProxyDataDirectory))
                throw new CommandLineException("--system-proxy-data-dir requires a non-empty directory path");
            try
            {
                systemProxyDataDirectory = Path.GetFullPath(systemProxyDataDirectory);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                throw new CommandLineException("--system-proxy-data-dir: " + ex.Message);
            }
        }
        ProxyProtocolMode effectiveProtocol = protocol ?? (command == "http" ? ProxyProtocolMode.HttpOnly : ProxyProtocolMode.Mixed);
        if ((proxyUsername is null) != (proxyPassphrase is null))
            throw new CommandLineException("--proxy-username and --proxy-passphrase must be provided together");
        if (proxyUsername is not null)
        {
            if (effectiveProtocol == ProxyProtocolMode.HttpOnly)
                throw new CommandLineException("--proxy-username and --proxy-passphrase require a SOCKS5-capable --protocol (socks5 or mixed)");
            if (Encoding.UTF8.GetByteCount(proxyUsername) is 0 or > 255 || Encoding.UTF8.GetByteCount(proxyPassphrase!) is 0 or > 255)
                throw new CommandLineException("--proxy-username and --proxy-passphrase each require 1 to 255 UTF-8 bytes");
        }
        if (harq && fecRepairs <= 0)
            throw new CommandLineException("--harq requires outer FEC: pass --fec or --fec-repairs N with N greater than 0");
        if (prefixSpecified && !obfsEnabled)
            throw new CommandLineException("--obfs-prefix requires --obfs");
        ReorderConfig? reorder = reorderEnabled
            ? new ReorderConfig(reorderDepth, TimeSpan.FromMilliseconds(reorderHoldMs), TimeSpan.FromMilliseconds(reorderLateMs))
            : null;
        CarrierSelectionMode effectiveCarrier = carrier ?? profile?.Carrier ?? CarrierSelectionMode.Auto;

        if (upTransport is not null && nextHops is null)
            throw new CommandLineException("--up-transport: requires --next HOST:PORT[,...]");
        if (command == "relay" && pathsSpecified && nextHops is null)
            throw new CommandLineException("--paths on relay controls onward paths and requires --next HOST:PORT[,...]");
        if (upstreamPassword is not null && nextHop is null)
            throw new CommandLineException("--up-password: requires --next");
        if (via is not null)
        {
            if (target is not null) throw new CommandLineException("--via replaces --server and cannot be combined with it");
            if (profile != null && profile.GetServerEndpoints().Count > 1)
                throw new CommandLineException("--via cannot be combined with a multi-server profile; pass --server HOST:PORT as the one via endpoint or use a single-server profile");
            if (viaPassword is null) viaPassword = environment("TSUBASA_VIA_PASSWORD");
            if (string.IsNullOrEmpty(viaPassword)) throw new CommandLineException("--via requires --via-password PW or TSUBASA_VIA_PASSWORD");
            if (enableHopMetrics) throw new CommandLineException("--hops is not supported with --via: carried inner sessions do not carry hop reports yet");
            if (look is not null) throw new CommandLineException("--look is not supported with --via yet: outer carried hops currently support plain or --obfs UDP");
        }
        else if (viaPassword is not null) throw new CommandLineException("--via-password: requires --via HOST:PORT");
        IReadOnlyList<IPEndPoint>? carryListens = null;
        if (carryListen is not null)
        {
            if (nextHop is not null) throw new CommandLineException("--carry-listen cannot be combined with --next middle mode; run a separate final carry listener");
            if (look is not null) throw new CommandLineException("--carry-listen supports plain and obfuscated UDP outer hops only; --look is not wired on carried listeners");
            if (carryPassword is null) carryPassword = environment("TSUBASA_CARRY_PASSWORD");
            if (string.IsNullOrEmpty(carryPassword)) throw new CommandLineException("--carry-listen requires --carry-password PW or TSUBASA_CARRY_PASSWORD");
            carryListens = ParseCarryListen(carryListen);
            if (carryPassword == password) throw new CommandLineException("--carry-password: must differ from the server's ordinary --password");
        }
        else if (carryPassword is not null) throw new CommandLineException("--carry-password: requires --carry-listen HOST:FIRST-LAST");
        if (look is null && (lookName is not null || lookSite is not null || lookShapePath is not null))
            throw new CommandLineException("--look-name, --look-site and --look-shape require --look quic");
        if (lookName is not null && !ClientProfile.IsValidLookName(lookName))
            throw new CommandLineException("--look-name: expected a DNS host name of ASCII letters, digits, hyphens and dots (not an IP address), got a value that is not one");
        if (look is not null)
        {
            if (obfsEnabled)
                throw new CommandLineException("--look quic cannot be combined with --obfs, --obfs-prefix or a profile obfsPrefix; QUIC look replaces outer obfuscation");
            if (postQuantum == PostQuantumPolicy.Disabled)
                throw new CommandLineException("--pq off cannot be combined with --look quic: the QUIC look handshake is inherently hybrid post-quantum; use --pq auto or require");
            if (isLocalProxy && lookName is null)
                throw new CommandLineException($"{command} --look quic requires --look-name NAME (the site name the relay fronts)");
            if (command == "relay" && lookSite is null)
                throw new CommandLineException("relay --look quic requires --look-site HOST:PORT (the real HTTP/3 site non-look senders are carried to)");
            if (lookShapePath is not null)
            {
                if (lookShapePath.Length == 0) throw new CommandLineException("--look-shape requires a non-empty path");
                string shapeJson;
                try { shapeJson = File.ReadAllText(lookShapePath); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    throw new CommandLineException($"--look-shape '{lookShapePath}': {ex.Message}");
                }
                try { lookShape = LookShapeCatalog.LoadJson(shapeJson).Samples[0]; }
                catch (Exception ex) when (ex is LookFormatException or LookCalibrationException)
                {
                    throw new CommandLineException($"--look-shape '{lookShapePath}': {ex.Message}");
                }
            }
            // Auto keeps the QUIC look over UDP. Explicit fake-TCP selects the TLS-record
            // shape of the look rather than disabling it: upstream uses the same --look flag
            // and changes wire style with the carrier underneath.
            if (effectiveCarrier == CarrierSelectionMode.Auto) effectiveCarrier = CarrierSelectionMode.Udp;
        }

        string? profileWarning = profile == null
            ? null
            : $"profile '{profile.Name}' sets fecGeneration={profile.FecGeneration}, fecRepairs={profile.FecRepairs}, harq={(profile.Harq ? "true" : "false")}, reorder={(profile.Reorder ? "true" : "false")}; FEC, HARQ and reorder do not apply in {command} stream mode and are ignored";

        return new RunOptions(
            command,
            ParseEndpoint(listen, "--listen", allowPortZero: isLocalProxy),
            needsTarget ? (via ?? serverEndpoints?[0] ?? ParseEndpoint(target!, command == "server" ? "--upstream" : "--server")) : null,
            password,
            fecRepairs,
            fecGeneration,
            harq,
            obfsEnabled ? obfsPrefix : null,
            reorder,
            isTunnel && !basic && !fecSpecified,
            control,
            profileWarning,
            effectiveCarrier,
            systemProxy,
            systemProxyDataDirectory,
            paths,
            carry,
            postQuantum ?? PostQuantumPolicy.Opportunistic,
            look,
            lookName,
            lookSite,
            lookShape,
            effectiveProtocol,
            proxyUsername,
            proxyPassphrase,
            nextHop,
            upstreamPassword,
            enableHopMetrics,
            carryListens,
            via,
            viaPassword,
            carryPassword,
            serverEndpoints,
            connectionWindowBytes,
            streamWindowBytes,
            tailRepair,
            nextHops,
            upTransport,
            reportInterval,
            congestionControl == true);
    }

    private static long ParseByteSize(string text, string option)
    {
        string value = text;
        long multiplier = 1;
        foreach ((string suffix, long factor) in new[] { ("GiB", 1024L * 1024 * 1024), ("MiB", 1024L * 1024), ("KiB", 1024L), ("G", 1000L * 1000 * 1000), ("M", 1000L * 1000), ("K", 1000L) })
        {
            if (value.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                value = value[..^suffix.Length];
                multiplier = factor;
                break;
            }
        }
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long count) ||
            count < 1 || count > (1024L * 1024 * 1024) / multiplier)
            throw new CommandLineException($"{option}: expected 1 byte..1 GiB (plain bytes, or K/M/G/KiB/MiB/GiB suffix), got '{text}'");
        return count * multiplier;
    }

    private static PostQuantumPolicy ParsePostQuantum(string text) => text.ToLowerInvariant() switch
    {
        "off" => PostQuantumPolicy.Disabled,
        "auto" => PostQuantumPolicy.Opportunistic,
        "require" => PostQuantumPolicy.Required,
        _ => throw new CommandLineException($"--pq: expected off, auto or require, got '{text}'"),
    };

    private static CarrierSelectionMode ParseCarrier(string text, string option) => text.ToLowerInvariant() switch
    {
        "udp" => CarrierSelectionMode.Udp,
        "fake-tcp" or "faketcp" => CarrierSelectionMode.FakeTcp,
        "auto" => CarrierSelectionMode.Auto,
        _ => throw new CommandLineException($"{option}: expected udp, fake-tcp (faketcp) or auto, got '{text}'"),
    };

    public static IReadOnlyList<IPEndPoint> ParseEndpointList(string value, string optionName)
    {
        if (!EndpointSpecs.TryParseClientEndpoints(value, out EndpointSpec[] specs, out string error))
            throw new CommandLineException(optionName + ": " + error);
        var endpoints = new IPEndPoint[specs.Length];
        for (int i = 0; i < specs.Length; i++)
            endpoints[i] = ParseEndpoint(specs[i].ToString(), optionName);
        return endpoints;
    }

    public static IPEndPoint ParseEndpoint(string value, string optionName, bool allowPortZero = false)
    {
        string host;
        string portText;
        if (value.StartsWith('[', StringComparison.Ordinal))
        {
            int close = value.IndexOf(']', StringComparison.Ordinal);
            if (close <= 1 || close + 1 >= value.Length || value[close + 1] != ':')
                throw new CommandLineException($"{optionName}: expected HOST:PORT, got '{value}'");
            host = value[1..close];
            portText = value[(close + 2)..];
        }
        else
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1)
                throw new CommandLineException($"{optionName}: expected HOST:PORT, got '{value}'");
            host = value[..colon];
            portText = value[(colon + 1)..];
            if (host.Contains(':', StringComparison.Ordinal))
                throw new CommandLineException($"{optionName}: bracket IPv6 hosts, e.g. [::1]:port");
        }
        if (!ushort.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) || (port == 0 && !allowPortZero))
            throw new CommandLineException(allowPortZero ? $"{optionName}: port must be 0..65535" : $"{optionName}: port must be 1..65535");
        if (host == "*") return new IPEndPoint(IPAddress.IPv6Any, port);
        if (IPAddress.TryParse(host, out var address)) return new IPEndPoint(address, port);
        try
        {
            IPAddress[] addresses = System.Net.Dns.GetHostAddresses(host);
            IPAddress? chosen = null;
            foreach (var candidate in addresses)
            {
                if (candidate.AddressFamily == AddressFamily.InterNetwork) { chosen = candidate; break; }
            }
            chosen ??= addresses.Length > 0 ? addresses[0] : null;
            if (chosen == null) throw new CommandLineException($"{optionName}: host '{host}' did not resolve");
            return new IPEndPoint(chosen, port);
        }
        catch (SocketException ex)
        {
            throw new CommandLineException($"{optionName}: cannot resolve host '{host}': {ex.Message}");
        }
    }

    /// <summary>Parses HOST:FIRST-LAST (or HOST:PORT) into concrete IPv4/IPv6 UDP endpoints, matching upstream --carry-listen.</summary>
    internal static IReadOnlyList<IPEndPoint> ParseCarryListen(string value)
    {
        string host;
        string portsText;
        if (value.StartsWith('[', StringComparison.Ordinal))
        {
            int close = value.IndexOf(']', StringComparison.Ordinal);
            if (close <= 1 || close + 1 >= value.Length || value[close + 1] != ':')
                throw new CommandLineException($"--carry-listen: expected HOST:FIRST-LAST, got '{value}'");
            host = value.Substring(1, close - 1);
            portsText = value[(close + 2)..];
        }
        else
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1)
                throw new CommandLineException($"--carry-listen: expected HOST:FIRST-LAST, got '{value}'");
            host = value[..colon];
            portsText = value[(colon + 1)..];
            if (host.Contains(':', StringComparison.Ordinal))
                throw new CommandLineException("--carry-listen: bracket IPv6 hosts, e.g. [::1]:40000-40031");
        }
        int dash = portsText.IndexOf('-');
        string firstText = dash < 0 ? portsText : portsText[..dash];
        string lastText = dash < 0 ? portsText : portsText[(dash + 1)..];
        if (!ushort.TryParse(firstText, NumberStyles.None, CultureInfo.InvariantCulture, out ushort first) || first == 0 ||
            !ushort.TryParse(lastText, NumberStyles.None, CultureInfo.InvariantCulture, out ushort last) || last < first)
            throw new CommandLineException($"--carry-listen: expected port range FIRST-LAST with 1 <= FIRST <= LAST <= 65535, got '{value}'");
        int count = last - first + 1;
        if (count > 1024) throw new CommandLineException("--carry-listen: at most 1024 ports may be configured");
        string formattedHost = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        IPEndPoint anchor = ParseEndpoint($"{formattedHost}:{first}", "--carry-listen");
        var endpoints = new List<IPEndPoint>(count);
        for (int port = first; port <= last; port++) endpoints.Add(new IPEndPoint(anchor.Address, port));
        return endpoints;
    }
}
