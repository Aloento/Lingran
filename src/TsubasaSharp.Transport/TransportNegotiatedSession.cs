namespace TsubasaSharp.Transport;

/// <summary>
/// The latest v2 session keys and identity agreed by an external, wire-compatible handshake
/// (for example the hybrid look handshake). The keys are the phase-one traffic keys installed by
/// that handshake; passing them to Transport skips its plain handshake and ML-KEM exchange.
/// Instances copy the key bytes and expose them only as read-only memory.
/// </summary>
public sealed class TransportNegotiatedSession
{
    public const int KeySize = 32;
    private readonly byte[] _clientToServerKey;
    private readonly byte[] _serverToClientKey;

    public TransportNegotiatedSession(uint sessionId, bool isClient, ulong negotiatedCapabilities,
        ReadOnlySpan<byte> clientToServerKey, ReadOnlySpan<byte> serverToClientKey)
    {
        if (sessionId == 0) throw new ArgumentOutOfRangeException(nameof(sessionId), "a latest session id must be non-zero");
        if ((negotiatedCapabilities & LatestCapabilities.Required) != LatestCapabilities.Required)
            throw new ArgumentException("negotiated capabilities must include latest CapPq and Cap312", nameof(negotiatedCapabilities));
        if ((negotiatedCapabilities & ~LatestCapabilities.Supported) != 0)
            throw new ArgumentException("negotiated capabilities contain bits outside the latest protocol", nameof(negotiatedCapabilities));
        if (clientToServerKey.Length != KeySize) throw new ArgumentException("client-to-server traffic key must be 32 bytes", nameof(clientToServerKey));
        if (serverToClientKey.Length != KeySize) throw new ArgumentException("server-to-client traffic key must be 32 bytes", nameof(serverToClientKey));
        SessionId = sessionId;
        IsClient = isClient;
        NegotiatedCapabilities = negotiatedCapabilities;
        _clientToServerKey = clientToServerKey.ToArray();
        _serverToClientKey = serverToClientKey.ToArray();
    }

    public uint SessionId { get; }
    /// <summary>True when this endpoint initiated the session; adoption requires it to match the endpoint role.</summary>
    public bool IsClient { get; }
    public ulong NegotiatedCapabilities { get; }
    public ReadOnlyMemory<byte> ClientToServerKey => _clientToServerKey;
    public ReadOnlyMemory<byte> ServerToClientKey => _serverToClientKey;

    internal void ValidateFor(TransportOptions options, bool isClient)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (IsClient != isClient) throw new ArgumentException("negotiated session role does not match the transport endpoint", nameof(isClient));
        ulong offered = LatestCapabilities.OfferedBy(options);
        if ((NegotiatedCapabilities & ~offered) != 0)
            throw new NotSupportedException("negotiated capabilities require a TransportOptions lane that is not enabled");
    }
}
