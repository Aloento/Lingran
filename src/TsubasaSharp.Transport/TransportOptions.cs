using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Transport;

/// <summary>
/// Latest-only transport configuration. The engine speaks the pinned upstream v2 protocol:
/// CapPq (ML-KEM-768 exchange) and Cap312 (short headers and frames) are negotiated when both
/// ends offer them. One explicit private local opt-in, MeshEnabled / CapMesh (bit 37), carries
/// section 10 mesh control frames; no legacy capability is ever offered.
/// </summary>
public sealed record TransportOptions
{
    /// <summary>32-byte pre-shared key. Derive it from a password with PasswordKeyDerivation.DerivePsk (Argon2id, upstream parameters).</summary>
    public byte[] Psk { get; init; } = [];

    /// <summary>Client only: the local inner /32 and /128 addresses declared to the server in FieldAddrs.</summary>
    public IReadOnlyList<InnerPrefix> InnerPrefixes { get; init; } = [];

    /// <summary>Outer FEC. Off by default, as for the upstream tun command line.</summary>
    public bool FecEnabled { get; init; }
    public int FecGeneration { get; init; } = 16;
    /// <summary>Repairs per generation this end asks the peer for (FieldFEC) and, before a peer declaration arrives, sends.</summary>
    public int FecRepairs { get; init; } = 2;
    /// <summary>Floor for adaptive FEC repairs per generation. Zero keeps the controller floor of one unless rest is earned (upstream -fec-min).</summary>
    public int FecMinRepairs { get; init; }
    /// <summary>Largest expected unrecovered source fraction allowed when adaptive FEC sizes repairs (upstream -fec-target).</summary>
    public double FecResidualTarget { get; init; } = 0.001;
    public TimeSpan FecFlushInterval { get; init; } = TimeSpan.FromMilliseconds(25);
    public bool HarqEnabled { get; init; } = true;

    /// <summary>Resequence received app datagrams by their DATA/FRAG sequence number.</summary>
    public bool ReorderEnabled { get; init; } = true;
    public TimeSpan ReorderHold { get; init; } = TimeSpan.FromMilliseconds(40);
    public int ReorderDepth { get; init; } = 256;

    /// <summary>
    /// Opt-in upstream-style per-path delivery-rate, RTT and loss-driven congestion control with
    /// aggregate pacing of DATA/FRAG app datagrams. Off by default, matching the upstream relay's
    /// experimental -cc flag. Both ends should enable it to exchange FieldReport samples every 20 ms.
    /// STREAM frames bypass the app pacer as upstream does but still count as carrying traffic;
    /// keepalives, reports and other control frames count as non-carrying traffic.
    /// </summary>
    public bool CongestionControlEnabled { get; init; }
    /// <summary>Maximum app datagrams waiting for pacing tokens or for an active carrier path when congestion control is enabled. Further sends are shed.</summary>
    public int CongestionQueueMaxDatagrams { get; init; } = 256;
    /// <summary>Maximum total app payload bytes waiting for pacing. Further sends are shed.</summary>
    public int CongestionQueueMaxBytes { get; init; } = 1_048_576;
    /// <summary>Longest pacing wait before a datagram is shed, matching the upstream relay's 50 ms cap. Delayed datagrams drain from bounded queue on Tick.</summary>
    public TimeSpan CongestionMaxPacingWait { get; init; } = TimeSpan.FromMilliseconds(50);

    /// <summary>Largest UDP payload this end sends. Upstream tun default is 1452; inner MTU is 1380. Over IPv6 the usable wire ceiling is 20 bytes lower.</summary>
    public int MaxWireDatagram { get; init; } = 1452;
    public int InnerMtu { get; init; } = 1380;

    /// <summary>
    /// Client only: calibrate the path's forbidden drop window and, when enabled below, its path
    /// MTU using PROBEREQ/PROBE rounds; on by default matching upstream -calibrate=true.
    /// Both ends always answer PROBEREQ and apply SIZES declarations, including when this is false.
    /// </summary>
    public bool PathMtuCalibrationEnabled { get; init; } = true;
    /// <summary>Client only: include path-MTU discovery in calibration rounds; on by default matching upstream -pmtu=true.</summary>
    public bool PathMtuDiscoveryEnabled { get; init; } = true;
    /// <summary>
    /// Offer v313 CapProbed: reports on a session with it carry a 128-bit came bitmap for PROBE
    /// packets, and a sender whose longest datagrams vanish sends eight unsolicited PROBEs (round
    /// 0xffffffff) from half that size to it, then caps later sends at the longest that came.
    /// Off makes this end omit the came bitmaps and use the old three-report 1220-byte ceiling.
    /// </summary>
    public bool CapProbedEnabled { get; init; } = true;
    /// <summary>Shape DATA/FRAG around a calibrated drop window: Auto pads out when there is room and otherwise splits; PadUp or Split force that choice.</summary>
    public PathMtuPolicy SizingPolicy { get; init; } = PathMtuPolicy.Auto;
    /// <summary>Optional pinned forbidden drop window, inclusive UDP payload bounds. Both null means no pinned window.</summary>
    public int? PathMtuWindowLow { get; init; }
    public int? PathMtuWindowHigh { get; init; }

    public TimeSpan KeepaliveInterval { get; init; } = TimeSpan.FromSeconds(15);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public TimeSpan SessionIdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>
    /// Offer v313 CapWaits on a CapStream session (PROTOCOL.md 5.6): once both ends negotiate CapWaits
    /// and CapStream, an idle session enters a silent wait instead of timing out at SessionIdleTimeout,
    /// keeping its streams for WaitsRetention after the peer was last heard. The waiting end sends
    /// nothing and resumes the same session when an authenticated packet arrives. Off makes this end
    /// ignore CapWaits and retain the old two-minute idle fault.
    /// </summary>
    public bool CapWaitsEnabled { get; init; } = true;
    /// <summary>CapWaits: how long an idle session is kept after the peer was last heard. Upstream uses one day; the value is configurable for short local tests.</summary>
    public TimeSpan WaitsRetention { get; init; } = TimeSpan.FromDays(1);
    /// <summary>
    /// Server: bound on sessions waiting silently for a sleeping initiator. Zero derives a soft cap from
    /// an eighth of the runtime's available memory at about 256 KiB per session; positive values pin
    /// the count. The longest silent sessions are given up first, and a waiter may be evicted to make
    /// room for a new handshake when MaxSessions is full.
    /// </summary>
    public int MaxWaitingSessions { get; init; }

    /// <summary>
    /// Opportunistic in-pieces one-RTT handshake (PROTOCOL.md 3.7): on a plain UDP primary carrier the
    /// client puts its ML-KEM-768 encapsulation key in field 5 across n distinct handshake datagrams
    /// and the server answers the completed key with n ciphertext pieces. Off makes this end behave
    /// as a responder/client that knows nothing of pieces, which is the old section 6 exchange.
    /// </summary>
    public bool HandshakeInPiecesEnabled { get; init; } = true;
    /// <summary>Client only: number of local UDP ports (1..4) used to send in-pieces handshakes. Every port sends distinct pieces, so a reply may arrive on any of them.</summary>
    public int HandshakeInPiecesPorts { get; init; } = 4;

    /// <summary>
    /// Server: bind the ordinary UDP primary listener. False makes a strict carrier-only server: no UDP socket is
    /// opened, and accepted external carriers (for example fake-TCP flows) are the only way sessions arrive.
    /// </summary>
    public bool UdpListenerEnabled { get; init; } = true;

    /// <summary>Server: if set, a client may declare only host routes inside one of these prefixes.</summary>
    public IReadOnlyList<InnerPrefix>? AllowedClientPrefixes { get; init; }
    /// <summary>Server: require the source address of an app datagram to be one of the current declared addresses of its session.</summary>
    public bool RequireDeclaredSource { get; init; } = true;
    /// <summary>Server: deliver a packet addressed to the inner address of another client to that client instead of the app gateway.</summary>
    public bool ClientToClient { get; init; }
    /// <summary>Server: maximum concurrent sessions; 0 means no transport-level limit. At the limit new authenticated handshakes get a v2 refusal and existing sessions keep running.</summary>
    public int MaxSessions { get; init; }
    /// <summary>Default retention for a resting session. Rest retains keys, counters, replay windows and path measurements; it is not a wire capability and never makes plain Transport advertise CapBack.</summary>
    public TimeSpan RestRetention { get; init; } = TimeSpan.FromHours(24);
    /// <summary>Server: when the last carrier of a carrier-only session closes, keep the session Resting until its retention deadline instead of closing it immediately.</summary>
    public bool RestOnCarrierLoss { get; init; } = true;
    /// <summary>Server: bound on sessions kept in Resting state; 0 means no extra bound. The oldest resting sessions are expired first.</summary>
    public int MaxRetainedSessions { get; init; } = 64;
    /// <summary>Local policy gate for IPv6 inner packets and declarations. No wire capability or field is added; false rejects IPv6 sends, declarations and deliveries.</summary>
    public bool IPv6Enabled { get; init; } = true;
    public int MaxDeclaredPrefixesPerClient { get; init; } = 8;

    /// <summary>
    /// Offers latest CapStream so upper layers can exchange opaque stream-layer packets as upstream STREAM
    /// frames (0x0F/0x13). Negotiated only when the peer also announces it. Raw-IP DATA/FRAG stays available.
    /// </summary>
    public bool StreamLaneEnabled { get; init; }
    /// <summary>With CapStream, also offers CapDatagram (upstream stream-layer UDP datagram connections).</summary>
    public bool StreamDatagramEnabled { get; init; }
    /// <summary>With CapStream, also offers latest Cap310 (both bits). Disabled until the stream layer verifies that protocol.</summary>
    public bool StreamCap310Enabled { get; init; }
    /// <summary>Advertise responder latest CapHops on the server and accept raw WantHops/Hops fields on a session with it. Upstream initiators need not announce CapHops to ask a responder that did. The caller owns relay health state; Transport only carries authenticated fields.</summary>
    public bool CapHopsEnabled { get; init; }
    /// <summary>Advertise and accept latest CapCarry. The caller owns carried-session lifecycle; Transport only carries raw classed STREAM packets.</summary>
    public bool CapCarryEnabled { get; init; }
    /// <summary>
    /// Opt-in local CapMesh capability (private bit 37): carry authenticated MAP (0x11) and VIA (0x12)
    /// frames and held/seen-from declaration fields on this session. Applied per session as the
    /// intersection of both endpoints' offers; the default keeps non-mesh peers byte-for-byte unchanged.
    /// </summary>
    public bool MeshEnabled { get; init; }
    /// <summary>
    /// Optional demultiplexer consulted for an incoming STREAM token when CapCarry was negotiated:
    /// true sends it to CarryStreamPacketReceived as a raw relay channel, false keeps the existing
    /// StreamConnection StreamPacketReceived lane. Arguments are (sessionId, token). Null preserves
    /// the existing STREAM routing. Must be quick and must not call back into the transport.
    /// </summary>
    public Func<uint, uint, bool>? CarryStreamClassifier { get; init; }

    internal void Validate(bool requirePsk = true)
    {
        if (Psk is null || (requirePsk ? Psk.Length != 32 : Psk.Length is not (0 or 32)))
            throw new ArgumentException("PSK must be exactly 32 bytes (use PasswordKeyDerivation.DerivePsk)", nameof(Psk));
        if (FecGeneration < 1 || FecGeneration > 256) throw new ArgumentOutOfRangeException(nameof(FecGeneration));
        if (FecRepairs < 0 || FecRepairs > 64) throw new ArgumentOutOfRangeException(nameof(FecRepairs));
        if (FecMinRepairs < 0 || FecMinRepairs > 64) throw new ArgumentOutOfRangeException(nameof(FecMinRepairs));
        if (!(FecResidualTarget > 0 && FecResidualTarget < 1)) throw new ArgumentOutOfRangeException(nameof(FecResidualTarget));
        if (FecFlushInterval < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(FecFlushInterval));
        if (ReorderDepth < 8 || ReorderDepth > 1 << 20) throw new ArgumentOutOfRangeException(nameof(ReorderDepth));
        if (ReorderHold < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(ReorderHold));
        if (CongestionQueueMaxDatagrams < 1 || CongestionQueueMaxDatagrams > 65_536)
            throw new ArgumentOutOfRangeException(nameof(CongestionQueueMaxDatagrams));
        if (CongestionQueueMaxBytes < 1 || CongestionQueueMaxBytes > 64 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(CongestionQueueMaxBytes));
        if (CongestionMaxPacingWait <= TimeSpan.Zero || CongestionMaxPacingWait > TimeSpan.FromSeconds(5))
            throw new ArgumentOutOfRangeException(nameof(CongestionMaxPacingWait));
        if (MaxWireDatagram < 128 || MaxWireDatagram > 65507) throw new ArgumentOutOfRangeException(nameof(MaxWireDatagram));
        if (InnerMtu < 20 || InnerMtu > MaxWireDatagram) throw new ArgumentOutOfRangeException(nameof(InnerMtu));
        if (SizingPolicy is not (PathMtuPolicy.Auto or PathMtuPolicy.PadUp or PathMtuPolicy.Split))
            throw new ArgumentException("unknown sizing policy", nameof(SizingPolicy));
        if ((PathMtuWindowLow is null) != (PathMtuWindowHigh is null)) throw new ArgumentException("PathMtuWindowLow and PathMtuWindowHigh must be set together", nameof(PathMtuWindowLow));
        if (PathMtuWindowLow is { } windowLow && PathMtuWindowHigh is { } windowHigh &&
            (windowLow < 0 || windowHigh < windowLow || windowHigh >= MaxWireDatagram))
            throw new ArgumentOutOfRangeException(nameof(PathMtuWindowLow), "The pinned drop window must be non-negative, ordered and below MaxWireDatagram.");
        if (KeepaliveInterval < TimeSpan.FromMilliseconds(10)) throw new ArgumentOutOfRangeException(nameof(KeepaliveInterval));
        if (ConnectTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(ConnectTimeout));
        if (SessionIdleTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(SessionIdleTimeout));
        if (WaitsRetention < TimeSpan.FromMilliseconds(100) || WaitsRetention > TimeSpan.FromDays(7)) throw new ArgumentOutOfRangeException(nameof(WaitsRetention));
        if (WaitsRetention < SessionIdleTimeout) throw new ArgumentOutOfRangeException(nameof(WaitsRetention), "WaitsRetention must not be shorter than SessionIdleTimeout");
        if (MaxWaitingSessions < 0) throw new ArgumentOutOfRangeException(nameof(MaxWaitingSessions));
        if (HandshakeInPiecesPorts < 1 || HandshakeInPiecesPorts > 4) throw new ArgumentOutOfRangeException(nameof(HandshakeInPiecesPorts));
        if (MaxSessions < 0) throw new ArgumentOutOfRangeException(nameof(MaxSessions));
        TransportRestPolicy.ValidateRetention(RestRetention);
        if (MaxRetainedSessions < 0) throw new ArgumentOutOfRangeException(nameof(MaxRetainedSessions));
        if (MaxDeclaredPrefixesPerClient < 1 || MaxDeclaredPrefixesPerClient > 8) throw new ArgumentOutOfRangeException(nameof(MaxDeclaredPrefixesPerClient));
        if (StreamDatagramEnabled && !StreamLaneEnabled)
            throw new ArgumentException("StreamDatagramEnabled requires StreamLaneEnabled (CapDatagram is only meaningful with CapStream)", nameof(StreamDatagramEnabled));
        if (StreamCap310Enabled && !StreamLaneEnabled)
            throw new ArgumentException("StreamCap310Enabled requires StreamLaneEnabled (Cap310 is only meaningful with CapStream)", nameof(StreamCap310Enabled));
        if (InnerPrefixes is null) throw new ArgumentException("InnerPrefixes must not be null", nameof(InnerPrefixes));
        foreach (InnerPrefix prefix in InnerPrefixes)
        {
            if (!prefix.IsHostRoute)
                throw new ArgumentException("inner declaration " + prefix + " must be a /32 or /128 host route", nameof(InnerPrefixes));
        }
        if (InnerPrefixes.Count > MaxDeclaredPrefixesPerClient)
            throw new ArgumentException("at most " + MaxDeclaredPrefixesPerClient + " inner addresses may be declared", nameof(InnerPrefixes));
        if (InnerPrefixes.Count > 0)
        {
            int v4 = 0, v6 = 0;
            foreach (InnerPrefix p in InnerPrefixes)
            {
                if (p.Address.AddressFamily == AddressFamily.InterNetwork) v4++; else v6++;
            }
            if (v4 > 0 && 2 + 5 * v4 > 250) throw new ArgumentException("too many IPv4 inner addresses for one FieldAddrs4 value", nameof(InnerPrefixes));
            if (v6 > 0 && 2 + 17 * v6 > 238) throw new ArgumentException("too many IPv6 inner addresses for one FieldAddrs6 value", nameof(InnerPrefixes));
        }
        if (AllowedClientPrefixes is not null)
        {
            foreach (InnerPrefix p in AllowedClientPrefixes)
                if (p.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                    throw new ArgumentException("allowed client prefix has an unsupported family", nameof(AllowedClientPrefixes));
        }
    }
}
