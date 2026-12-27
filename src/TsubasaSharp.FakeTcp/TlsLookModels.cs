using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.FakeTcp;

/// <summary>Why a TLS-look hybrid handshake was ignored, refused or failed.</summary>
public enum TlsLookHandshakeError
{
    None,
    NotOurs,
    ShortPacket,
    AuthFailed,
    StaleTimestamp,
    Malformed,
    Replay,
    NoCommonVersion,
    RefusedKey,
    InvalidState,
    CryptoFailed,
}

/// <summary>The outcome of offering one server segment to a <see cref="TlsLookClientHandshake"/>.</summary>
public enum TlsLookClientVerdict { Ignored, Completed, Failed }

/// <summary>The outcome of a complete ClientHello offered to a <see cref="TlsLookServer"/>.</summary>
public enum TlsLookServerVerdict { Ignored, Answered, Refused }

/// <summary>The outcome of offering one segment to a <see cref="TlsLookSegmentAcceptor"/>.</summary>
public enum TlsLookSegmentVerdict { Wait, Answered, Repeat, Refused }

/// <summary>A further path of an existing session opened by a hybrid handshake.</summary>
public sealed record TlsLookPathJoin(uint SessionId, byte Path, bool Back = false);

/// <summary>Client-side parameters for the TLS 1.3 shaped hybrid handshake.</summary>
public sealed record TlsLookClientOptions
{
    /// <summary>Legacy fixed TCP cut used for a first contact and for ordinary TLS Look replies.</summary>
    public const int DefaultMaximumSegmentSize = 1400;
    /// <summary>The largest ClientHello record accepted by the TCP-header Look.</summary>
    public const int MaximumSegmentSizeLimit = 2800;
    /// <summary>PQ, base stream, Cap312 short-header protocol and the Look CapTwoKeys hello style.</summary>
    public const ulong DefaultCapabilities =
        ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.Cap312 | ProtocolV2.CapTwoKeys;

    /// <summary>Capability bits written into the authenticated hybrid-init field.</summary>
    public ulong Capabilities { get; init; } = DefaultCapabilities;
    public byte MinVersion { get; init; } = ProtocolV2.Version;
    public byte MaxVersion { get; init; } = ProtocolV2.Version;
    /// <summary>Open a further path instead of creating a session.</summary>
    public TlsLookPathJoin? Path { get; init; }
    /// <summary>Offer a returning-browser session ticket, sized by the site name.</summary>
    public bool Returns { get; init; }
    /// <summary>Total ECH payload length, including the 12-byte nonce. Upstream accepts 144, 176, 208 or 240.</summary>
    public int EchPayloadLength { get; init; } = 176;
    /// <summary>
    /// Maximum TCP payload size used for a new-style ClientHello (known CapTwoKeys peer)
    /// and for replies when this client announces CapAnyCut. The connector supplies the
    /// remote MSS seen during the fake-TCP handshake; the default is the legacy 1400-byte
    /// Look segment size. Values from 64 through 2800 are accepted.
    /// </summary>
    public int MaximumSegmentSize { get; init; } = DefaultMaximumSegmentSize;
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>Returning-browser TLS ticket sizes derived from the asked site name.</summary>
public static class TlsLookTickets
{
    private static readonly string[] GoogleSuffixes =
    [
        "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com",
    ];

    /// <summary>Ticket bytes offered in a TLS ClientHello for this site name.</summary>
    public static int GivenBeforeTicketLength(string serverName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serverName);
        string name = serverName.ToLowerInvariant();
        foreach (string suffix in GoogleSuffixes)
            if (name == suffix || name.EndsWith("." + suffix, StringComparison.Ordinal))
                return 393 + System.Text.Encoding.ASCII.GetByteCount(name);
        return 192;
    }
}

/// <summary>Server-side parameters for the TLS 1.3 shaped hybrid handshake.</summary>
public sealed record TlsLookServerOptions
{
    /// <summary>The pre-shared keys tried by index; entries must each be 32 bytes.</summary>
    public required IReadOnlyList<byte[]> PreSharedKeys { get; init; }
    public ulong Capabilities { get; init; } = TlsLookClientOptions.DefaultCapabilities;
    public byte MinVersion { get; init; } = ProtocolV2.Version;
    public byte MaxVersion { get; init; } = ProtocolV2.Version;
    /// <summary>Returns true for a key index whose valid handshakes receive no answer.</summary>
    public Func<int, bool>? RefuseKey { get; init; }
    /// <summary>For a returning path, says whether the named session exists. Null treats it as present.</summary>
    public Func<uint, bool>? Here { get; init; }
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>Cipher suite and application-data record sizes for a named site answer shape.</summary>
public sealed record TlsLookFlight(ushort Suite, IReadOnlyList<int> Records);

/// <summary>Result of processing one complete server segment.</summary>
public readonly record struct TlsLookClientResult(
    TlsLookClientVerdict Verdict,
    Session? Session,
    TlsLookHandshakeError Error);

/// <summary>Answer produced for an accepted ClientHello, including a version refusal answer.</summary>
public sealed class TlsLookServerAnswer
{
    internal TlsLookServerAnswer(
        IReadOnlyList<byte[]> segments,
        Session? session,
        int keyIndex,
        TlsLookPathJoin? path,
        string serverName,
        TlsLookHandshakeError error,
        TlsLookNegotiatedSession? negotiatedSession = null)
    {
        Segments = segments;
        Session = session;
        KeyIndex = keyIndex;
        Path = path;
        ServerName = serverName;
        Error = error;
        NegotiatedSession = negotiatedSession;
    }

    public IReadOnlyList<byte[]> Segments { get; }
    /// <summary>Null for a version refusal answer. For a path handshake the returned session is not to be adopted.</summary>
    public Session? Session { get; }
    public int KeyIndex { get; }
    public TlsLookPathJoin? Path { get; }
    /// <summary>Established hybrid material for a new-session answer; null for refusals and path handshakes.</summary>
    public TlsLookNegotiatedSession? NegotiatedSession { get; }
    public string ServerName { get; }
    public TlsLookHandshakeError Error { get; }
}

/// <summary>Result of a complete ClientHello offered to a <see cref="TlsLookServer"/>.</summary>
public readonly record struct TlsLookServerResult(
    TlsLookServerVerdict Verdict,
    TlsLookServerAnswer? Answer,
    TlsLookHandshakeError Error,
    int KeyIndex);

/// <summary>Result of a segment offered to a <see cref="TlsLookSegmentAcceptor"/>.</summary>
public readonly record struct TlsLookSegmentOffer(
    TlsLookSegmentVerdict Verdict,
    IReadOnlyList<byte[]> Out,
    Session? Session,
    int KeyIndex,
    TlsLookPathJoin? Path,
    string Name,
    TlsLookHandshakeError Error)
{
    /// <summary>Established hybrid material for a new-session answer; null for refusals, repeats and path handshakes.</summary>
    public TlsLookNegotiatedSession? NegotiatedSession { get; init; }
}
