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
    /// Carrier policy. <see cref="CarrierSelectionMode.Auto"/> (the default) and
    /// <see cref="CarrierSelectionMode.Udp"/> currently use UDP only: auto does not yet probe or fall
    /// back to fake-TCP. <see cref="CarrierSelectionMode.FakeTcp"/> selects the TLS-record look over
    /// fake-TCP carriers and requires <see cref="LookName"/>; plain fake-TCP without look is not wired yet.
    /// Auto look sessions never leave UDP. Ordinary relay streams use only upstream public capabilities.
    /// </summary>
    public CarrierSelectionMode Carrier { get; init; } = CarrierSelectionMode.Auto;

    /// <summary>
    /// Legacy auto-fallback delay retained for source compatibility and validation. Auto currently stays on UDP for the full <see cref="HandshakeTimeout"/>.
    /// </summary>
    public TimeSpan UdpFallbackDelay { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Legacy fake-TCP attempt bound retained for source compatibility and validation. TLS look dials use the smaller of five seconds and <see cref="HandshakeTimeout"/>.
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
    /// handshakes always offer a ticket. This only shapes the look: every look session still
    /// authenticates fresh hybrid keys and no session is resumed or reused. A relay flow that
    /// rests and comes back needs the CapBack lifecycle, which latest Transport does not implement yet.
    /// </summary>
    public bool LookReturning { get; init; }

    /// <summary>
    /// Total number of simultaneous latest transport paths, including the primary path. Defaults to 1.
    /// For QUIC and TLS look sessions, paths 1..N-1 are opened with authenticated returning-ticket
    /// path-join look handshakes; plain and obfuscated UDP sessions add independently bound UDP sockets. Values are 1 to 16.
    /// </summary>
    public int Paths { get; init; } = 1;
}
