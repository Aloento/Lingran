using TsubasaSharp.Carrier;
using TsubasaSharp.Protocol;
using TsubasaSharp.Streams;

namespace TsubasaSharp.Client.Relay;

/// <summary>Options for <see cref="RelayStreamClient"/>. All timings are measured with <see cref="TimeProvider"/>.</summary>
public sealed class RelayStreamClientOptions
{
    /// <summary>Legacy staged-handshake timeout, retained for source compatibility and validation. The latest Transport connector uses <see cref="HandshakeTimeout"/>.</summary>
    public TimeSpan HandshakeInitialTimeout { get; init; } = TimeSpan.FromMilliseconds(250);

    /// <summary>Legacy upper bound for a staged handshake attempt, retained for source compatibility and validation.</summary>
    public TimeSpan HandshakeMaxTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Overall deadline for completing the v2 handshake, including all attempts. Defaults to 30 seconds.
    /// <see cref="Timeout.InfiniteTimeSpan"/> disables the overall deadline; cancellation still stops retries.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Time source for look-handshake retry timers. Defaults to <see cref="TimeProvider.System"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Retired private TSMS/1 mux tuning retained only for source compatibility. Latest relay sessions ignore it.</summary>
    public StreamMuxOptions? MuxOptions { get; init; }

    /// <summary>Legacy private relay UDP tuning retained for source compatibility and validation. Latest relay UDP flows use the upstream stream datagram limits.</summary>
    public RelayUdpOptions? UdpOptions { get; init; }

    /// <summary>
    /// Carrier policy. <see cref="CarrierSelectionMode.Auto"/> (the default) starts on UDP. For a plain
    /// relay and look session it leaves UDP only when the raw fake-TCP probe succeeds: it attaches a
    /// second fake-TCP carrier while UDP remains available, then the Transport judge moves traffic only
    /// after measured transfer windows. If UDP does not establish within <see cref="UdpFallbackDelay"/> it
    /// tries fake-TCP and adds a UDP path for measured takeover back where supported. Without raw
    /// fake-TCP support auto stays on UDP. Auto look/obfuscated sessions stay on UDP to preserve their
    /// wrappers. <see cref="CarrierSelectionMode.FakeTcp"/> without <see cref="LookName"/> is the plain
    /// fake-TCP carrier; with a name it selects TLS-record look over fake-TCP. Obfuscation cannot be
    /// combined with fake-TCP. Ordinary relay streams use only public capabilities. Look sessions may
    /// advertise CapBack when <see cref="LookRests"/> is enabled; plain and obfuscated sessions never rest.
    /// </summary>
    public CarrierSelectionMode Carrier { get; init; } = CarrierSelectionMode.Auto;

    /// <summary>
    /// Time a plain automatic session waits for its initial UDP handshake before trying fake-TCP. Defaults to two seconds.
    /// </summary>
    public TimeSpan UdpFallbackDelay { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Bound for an automatic or explicit fake-TCP dial, including TLS look. The shorter of this value and <see cref="HandshakeTimeout"/> is used.
    /// </summary>
    public TimeSpan FakeTcpConnectTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Retired private Layer 3 datagram rail options. A non-null value is rejected with
    /// <see cref="NotSupportedException"/>; latest raw-IP sessions use the separate raw-IP transport.
    /// </summary>
    public TunnelDatagramRailOptions? L3Datagrams { get; init; }

    /// <summary>
    /// Post-quantum policy retained for source compatibility. Latest Transport sessions always require CapPq and
    /// hybrid ML-KEM-768 keys: <see cref="PostQuantumPolicy.Disabled"/> is rejected before networking, while
    /// Opportunistic and Required both use the always-required exchange. Look handshakes install the same fresh
    /// hybrid keys directly without a second exchange.
    /// </summary>
    public PostQuantumPolicy PostQuantum { get; init; } = PostQuantumPolicy.Opportunistic;

    /// <summary>
    /// Server name for a look handshake (the SNI in the synthetic ClientHello and the ECH payload
    /// bound to the handshake). UDP and Auto use the QUIC look handshake and shape data packets as
    /// QUIC short-header packets. Explicit <see cref="CarrierSelectionMode.FakeTcp"/> selects the
    /// TLS-record look handshake over fake-TCP carriers; the server needs a look site to enable it.
    /// Auto look never leaves UDP. Cannot be combined with the <c>obfs</c> argument of ConnectAsync.
    /// </summary>
    public string? LookName { get; init; }

    /// <summary>
    /// Offer a returning-browser session ticket on look handshakes. For QUIC look the first
    /// flight also carries a random 0-RTT-sized cover datagram behind the hello. Further path
    /// handshakes always offer a ticket. This only shapes the look: every fresh session still
    /// authenticates fresh hybrid keys. Reuse of a resting session is a separate CapBack lifecycle.
    /// </summary>
    public bool LookReturning { get; init; }

    /// <summary>
    /// Let an idle look session rest and come back, advertising the look-layer CapBack bit when true.
    /// Resting requires no open relay stream or UDP flow; after <see cref="LookRestDelay"/> without
    /// application activity the transport releases its flow carriers. Opening the next stream or flow
    /// authenticates a fresh Back look flow and resumes the same session id, phase-one keys, counters
    /// and path measurements. Applies to QUIC look and TLS-record look over fake-TCP. Defaults to true.
    /// </summary>
    public bool LookRests { get; init; } = true;

    /// <summary>Application-idle interval before a look session with CapBack is put to rest. Defaults to 29 seconds.</summary>
    public TimeSpan LookRestDelay { get; init; } = TimeSpan.FromSeconds(29);

    /// <summary>How long the relay retains a resting look session for its next Back flow, from one second to seven days. Defaults to 24 hours.</summary>
    public TimeSpan LookRestRetention { get; init; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Number of ordinary latest transport paths requested, including the primary path. Defaults to 1.
    /// For QUIC and TLS look sessions, paths 1..N-1 are opened with authenticated returning-ticket
    /// path-join look handshakes; plain and obfuscated UDP sessions add independently bound UDP sockets. Values are 1 to 16.
    /// A plain automatic session's measured fake-TCP shadow carrier (or a UDP recovery path after fake-TCP fallback)
    /// is additional to this count.
    /// </summary>
    public int Paths { get; init; } = 1;

    /// <summary>Reliable stream receive window per stream, in bytes. Defaults to 32 MiB.</summary>
    public long StreamReceiveWindowBytes { get; init; } = 32L * 1024 * 1024;

    /// <summary>Reliable stream connection aggregate receive window, in bytes. Defaults to 64 MiB.</summary>
    public long ConnectionReceiveWindowBytes { get; init; } = 64L * 1024 * 1024;

    /// <summary>
    /// Request and accept authenticated latest Hops reports so <see cref="RelayStreamClient.HopStatuses"/>
    /// can describe this hop and chain links beyond it. Defaults to false for ordinary proxy and exit sessions;
    /// a relay middle enables it on its upstream client, and socks5/http --hops enables it for the first relay.
    /// Upstream CapHops is responder-announced: the peer must announce it, but the negotiation intersection may omit it.
    /// </summary>
    public bool EnableHopMetrics { get; init; }

    /// <summary>
    /// Require CapStream, CapDatagram and Cap310 on the peer. Defaults to true for ordinary relay proxy clients.
    /// A relay middle may set false to use a raw-IP-only next hop (for example a pinned upstream middle, which
    /// strips stream capabilities); raw-IP forwarding still works, while OpenStreamAsync/OpenUdpAsync fail
    /// explicitly because the negotiated session lacks those stream capabilities.
    /// </summary>
    public bool RequireStreamLane { get; init; } = true;

    /// <summary>Send upstream tail repairs sized to measured loss (default true). False repairs only after loss has been found.</summary>
    public bool TailRepairEnabled { get; init; } = true;
    /// <summary>
    /// Opt into the latest transport's congestion response for application datagrams: a bounded pacing
    /// queue, measured-rate pacing, and a wait limit of 50 ms. Off by default. Reliable streams bypass
    /// the application-datagram pacer. Both ends should opt in for full feedback; the server side is
    /// enabled with <c>serve --cc on</c>.
    /// </summary>
    public bool CongestionControlEnabled { get; init; }
}
